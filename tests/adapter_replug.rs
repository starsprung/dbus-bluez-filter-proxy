// dbus-bluez-filter-proxy: BlueZ-aware filtering D-Bus proxy.
// Copyright (C) 2026 Shaun Starsprung
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with this program.  If not, see <https://www.gnu.org/licenses/>.

//! Adapter removal / re-add as seen by a client through the proxy.
//!
//! The adapter watcher updates the shared allow-list on its own
//! upstream connection, in response to the same `InterfacesAdded` /
//! `InterfacesRemoved` signals the relay is filtering, so its update
//! races the signal stream:
//!
//!   * on removal it flips early. The kernel adapter is already gone
//!     when the first signal of BlueZ's removal burst arrives, so the
//!     list empties before the relay has forwarded the rest of the
//!     burst;
//!   * on re-add it flips late, just after the relay has already
//!     judged the adapter's `InterfacesAdded`.
//!
//! These tests drive the shared filter by hand (`TestEnv::set_filter`)
//! to reproduce each ordering, with a fake BlueZ emitting the
//! signals. A client that tracks adapters from the signals (Bleak
//! does) must end up with the right view either way.

mod helpers;

use std::collections::HashMap;
use std::time::Duration;

use dbus_bluez_filter_proxy::filter::FilterConfig;
use futures_util::StreamExt;
use helpers::{TestEnv, TestEnvBuilder};
use zbus::zvariant::{ObjectPath, Value};

/// The configured adapter.
const OUR_MAC: &str = "AA:BB:CC:DD:EE:01";
/// Some other adapter on the host that must never become visible.
const FOREIGN_MAC: &str = "AA:BB:CC:DD:EE:02";

const OM: &str = "org.freedesktop.DBus.ObjectManager";

/// One signal as the client received it: member, the signal's PATH
/// header, and for ObjectManager signals the object path the body
/// announces.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Seen {
    member: String,
    path: String,
    announced: Option<String>,
}

fn seen(member: &str, path: &str, announced: Option<&str>) -> Seen {
    Seen {
        member: member.into(),
        path: path.into(),
        announced: announced.map(str::to_owned),
    }
}

/// The configured MAC, allow-list seeded at hci1 the way main()
/// resolves it at startup.
async fn start_env() -> TestEnv {
    TestEnvBuilder::new()
        .with_bluez_allow_macs(vec![OUR_MAC.into()])
        .with_filter_allow_bluez_paths(vec!["/org/bluez/hci1".into()])
        .start()
        .await
        .expect("env start")
}

async fn fake_bluez(env: &TestEnv) -> zbus::Connection {
    zbus::ConnectionBuilder::address(env.upstream_addr())
        .unwrap()
        .name("org.bluez")
        .unwrap()
        .build()
        .await
        .expect("register fake bluez")
}

/// Connect through the proxy and subscribe to every signal from
/// org.bluez. `add_match_rule` is a method call, so once it returns
/// the daemon has the rule and every later signal is routed to us.
async fn subscribed_client(env: &TestEnv) -> (zbus::Connection, zbus::MessageStream) {
    let client = zbus::ConnectionBuilder::address(env.proxy_addr())
        .unwrap()
        .build()
        .await
        .expect("connect via proxy");
    let stream = zbus::MessageStream::from(client.clone());
    zbus::fdo::DBusProxy::new(&client)
        .await
        .unwrap()
        .add_match_rule("type='signal',sender='org.bluez'".try_into().unwrap())
        .await
        .unwrap();
    (client, stream)
}

async fn interfaces_added(bluez: &zbus::Connection, path: &str, ifaces: &[(&str, Option<&str>)]) {
    let mut body: HashMap<&str, HashMap<&str, Value>> = HashMap::new();
    for (iface, address) in ifaces {
        let mut props: HashMap<&str, Value> = HashMap::new();
        if let Some(a) = address {
            props.insert("Address", Value::from(*a));
        }
        props.insert("Powered", Value::from(false));
        body.insert(iface, props);
    }
    bluez
        .emit_signal(None::<&str>, "/", OM, "InterfacesAdded", &(ObjectPath::try_from(path).unwrap(), body))
        .await
        .unwrap();
}

async fn interfaces_removed(bluez: &zbus::Connection, path: &str, ifaces: &[&str]) {
    bluez
        .emit_signal(None::<&str>, "/", OM, "InterfacesRemoved", &(ObjectPath::try_from(path).unwrap(), ifaces))
        .await
        .unwrap();
}

async fn adapter_added(bluez: &zbus::Connection, path: &str, mac: &str) {
    interfaces_added(
        bluez,
        path,
        &[
            ("org.freedesktop.DBus.Properties", None),
            ("org.bluez.Adapter1", Some(mac)),
            ("org.bluez.GattManager1", None),
        ],
    )
    .await;
}

async fn adapter_removed(bluez: &zbus::Connection, path: &str) {
    interfaces_removed(
        bluez,
        path,
        &["org.freedesktop.DBus.Properties", "org.bluez.Adapter1", "org.bluez.GattManager1"],
    )
    .await;
}

async fn props_changed(bluez: &zbus::Connection, path: &str, iface: &str) {
    let mut changed: HashMap<&str, Value> = HashMap::new();
    changed.insert("Powered", Value::from(true));
    let invalidated: &[&str] = &[];
    bluez
        .emit_signal(
            None::<&str>,
            path,
            "org.freedesktop.DBus.Properties",
            "PropertiesChanged",
            &(iface, changed, invalidated),
        )
        .await
        .unwrap();
}

/// Emitted last by each test. It sits outside `/org/bluez`, so it
/// always passes, and the relay preserves order, so receiving it
/// means every earlier signal has been forwarded or dropped.
async fn sentinel(bluez: &zbus::Connection) {
    bluez
        .emit_signal(None::<&str>, "/sentinel", "com.example.Test", "Done", &())
        .await
        .unwrap();
}

/// Collect bluez-tree signals until the sentinel arrives.
async fn collect(stream: &mut zbus::MessageStream) -> Vec<Seen> {
    let mut out = Vec::new();
    let deadline = tokio::time::sleep(Duration::from_secs(3));
    tokio::pin!(deadline);
    loop {
        tokio::select! {
            _ = &mut deadline => panic!("sentinel never arrived; got so far: {out:#?}"),
            msg = stream.next() => {
                let Some(Ok(msg)) = msg else { panic!("client stream ended; got so far: {out:#?}") };
                let header = msg.header();
                if header.message_type() != zbus::message::Type::Signal { continue; }
                let member = header.member().map(|m| m.to_string()).unwrap_or_default();
                let path = header.path().map(|p| p.to_string()).unwrap_or_default();
                if member == "Done" { return out; }
                if !path.starts_with("/org/bluez") && path != "/" { continue; }
                let announced = match (header.interface().map(|i| i.as_str()), member.as_str()) {
                    (Some(OM), "InterfacesAdded") => {
                        let (p, _): (zbus::zvariant::OwnedObjectPath, HashMap<String, HashMap<String, zbus::zvariant::OwnedValue>>) =
                            msg.body().deserialize().expect("InterfacesAdded body");
                        Some(p.to_string())
                    }
                    (Some(OM), "InterfacesRemoved") => {
                        let (p, _): (zbus::zvariant::OwnedObjectPath, Vec<String>) =
                            msg.body().deserialize().expect("InterfacesRemoved body");
                        Some(p.to_string())
                    }
                    _ => None,
                };
                out.push(Seen { member, path, announced });
            }
        }
    }
}

/// The incident: the watcher empties the allow-list as soon as the
/// removal burst starts and only re-adds the adapter after the relay
/// has already seen it come back (here: never). The client must
/// still see the whole removal and the re-add.
#[tokio::test]
async fn removal_and_readd_reach_client_when_allow_list_flips_early() {
    let env = start_env().await;
    let bluez = fake_bluez(&env).await;
    let (_client, mut stream) = subscribed_client(&env).await;

    // What reconcile() publishes on the burst's first signal: the
    // kernel adapter is already gone.
    env.set_filter(FilterConfig::bluez_allow(vec![]));

    interfaces_removed(&bluez, "/org/bluez/hci1/dev_11_22_33_44_55_01", &["org.bluez.Device1"]).await;
    props_changed(&bluez, "/org/bluez/hci1", "org.bluez.Adapter1").await;
    adapter_removed(&bluez, "/org/bluez/hci1").await;
    // Re-added at the same index. The watcher's update is never
    // published, so the shared list stays empty.
    adapter_added(&bluez, "/org/bluez/hci1", OUR_MAC).await;
    props_changed(&bluez, "/org/bluez/hci1", "org.bluez.Adapter1").await;
    interfaces_added(&bluez, "/org/bluez/hci1/dev_11_22_33_44_55_02", &[("org.bluez.Device1", None)]).await;
    sentinel(&bluez).await;

    let got = collect(&mut stream).await;
    assert_eq!(
        got,
        vec![
            seen("InterfacesRemoved", "/", Some("/org/bluez/hci1/dev_11_22_33_44_55_01")),
            seen("PropertiesChanged", "/org/bluez/hci1", None),
            seen("InterfacesRemoved", "/", Some("/org/bluez/hci1")),
            seen("InterfacesAdded", "/", Some("/org/bluez/hci1")),
            seen("PropertiesChanged", "/org/bluez/hci1", None),
            seen("InterfacesAdded", "/", Some("/org/bluez/hci1/dev_11_22_33_44_55_02")),
        ]
    );
}

/// After the removal, a *different* adapter takes the old index
/// while the shared list still names that index (the watcher has
/// not caught up). It must stay hidden, along with everything under
/// it. When the configured adapter returns at a new index it must
/// become visible straight away, again ahead of the watcher.
#[tokio::test]
async fn foreign_adapter_at_old_index_stays_hidden_with_stale_allow_list() {
    let env = start_env().await;
    let bluez = fake_bluez(&env).await;
    let (_client, mut stream) = subscribed_client(&env).await;

    adapter_removed(&bluez, "/org/bluez/hci1").await;
    adapter_added(&bluez, "/org/bluez/hci1", FOREIGN_MAC).await;
    props_changed(&bluez, "/org/bluez/hci1", "org.bluez.Adapter1").await;
    interfaces_added(&bluez, "/org/bluez/hci1/dev_11_22_33_44_55_03", &[("org.bluez.Device1", None)]).await;
    adapter_added(&bluez, "/org/bluez/hci2", OUR_MAC).await;
    props_changed(&bluez, "/org/bluez/hci2", "org.bluez.Adapter1").await;
    sentinel(&bluez).await;

    let got = collect(&mut stream).await;
    assert_eq!(
        got,
        vec![
            seen("InterfacesRemoved", "/", Some("/org/bluez/hci1")),
            seen("InterfacesAdded", "/", Some("/org/bluez/hci2")),
            seen("PropertiesChanged", "/org/bluez/hci2", None),
        ]
    );
}

/// Same foreign takeover, but with the watcher's update already in
/// (the list is empty because the configured MAC is absent). The
/// foreign adapter must stay hidden here too.
#[tokio::test]
async fn foreign_adapter_at_old_index_stays_hidden_after_watcher_update() {
    let env = start_env().await;
    let bluez = fake_bluez(&env).await;
    let (_client, mut stream) = subscribed_client(&env).await;

    env.set_filter(FilterConfig::bluez_allow(vec![]));
    adapter_removed(&bluez, "/org/bluez/hci1").await;
    adapter_added(&bluez, "/org/bluez/hci1", FOREIGN_MAC).await;
    props_changed(&bluez, "/org/bluez/hci1", "org.bluez.Adapter1").await;
    sentinel(&bluez).await;

    let got = collect(&mut stream).await;
    assert_eq!(got, vec![seen("InterfacesRemoved", "/", Some("/org/bluez/hci1"))]);
}

/// Partial interface changes on a visible adapter (BlueZ adds and
/// drops interfaces like `org.bluez.Media1` on a live adapter) pass
/// through and do not end the adapter's visibility.
#[tokio::test]
async fn partial_interface_removal_keeps_adapter_visible() {
    let env = start_env().await;
    let bluez = fake_bluez(&env).await;
    let (_client, mut stream) = subscribed_client(&env).await;

    env.set_filter(FilterConfig::bluez_allow(vec![]));
    interfaces_removed(&bluez, "/org/bluez/hci1", &["org.bluez.Media1"]).await;
    props_changed(&bluez, "/org/bluez/hci1", "org.bluez.Adapter1").await;
    adapter_removed(&bluez, "/org/bluez/hci1").await;
    props_changed(&bluez, "/org/bluez/hci1", "org.bluez.Adapter1").await;
    sentinel(&bluez).await;

    let got = collect(&mut stream).await;
    assert_eq!(
        got,
        vec![
            seen("InterfacesRemoved", "/", Some("/org/bluez/hci1")),
            seen("PropertiesChanged", "/org/bluez/hci1", None),
            seen("InterfacesRemoved", "/", Some("/org/bluez/hci1")),
        ],
        "only the removal of org.bluez.Adapter1 should end visibility"
    );
}

/// A client that connects while the shared list is stale and reads
/// the tree with GetManagedObjects (Bleak does this once, at
/// startup) must get adapters judged by their own `Address`, and
/// later signals must agree with that reply.
#[tokio::test]
async fn get_managed_objects_judges_adapters_by_address() {
    // Stale list: still names hci1, which now belongs to a foreign
    // adapter; the configured adapter is at hci2.
    let env = start_env().await;
    let bluez = zbus::ConnectionBuilder::address(env.upstream_addr())
        .unwrap()
        .name("org.bluez")
        .unwrap()
        .serve_at("/", zbus::fdo::ObjectManager)
        .unwrap()
        .serve_at("/org/bluez/hci1", FakeAdapter(FOREIGN_MAC))
        .unwrap()
        .serve_at("/org/bluez/hci1/dev_11_22_33_44_55_04", FakeDevice)
        .unwrap()
        .serve_at("/org/bluez/hci2", FakeAdapter(OUR_MAC))
        .unwrap()
        .serve_at("/org/bluez/hci2/dev_11_22_33_44_55_05", FakeDevice)
        .unwrap()
        .build()
        .await
        .expect("register fake bluez");
    let (client, mut stream) = subscribed_client(&env).await;

    let mgr = zbus::fdo::ObjectManagerProxy::builder(&client)
        .destination("org.bluez")
        .unwrap()
        .path("/")
        .unwrap()
        .build()
        .await
        .unwrap();
    let objs = mgr.get_managed_objects().await.expect("GMO");
    // zbus's ObjectManager also lists the intermediate `/org` and
    // `/org/bluez` nodes (real BlueZ lists `/org/bluez`); only the
    // adapter subtrees matter here.
    let mut paths: Vec<String> = objs
        .keys()
        .map(|p| p.to_string())
        .filter(|p| p.starts_with("/org/bluez/"))
        .collect();
    paths.sort();
    assert_eq!(
        paths,
        vec!["/org/bluez/hci2", "/org/bluez/hci2/dev_11_22_33_44_55_05"],
        "GMO must show exactly the configured adapter and its subtree"
    );

    props_changed(&bluez, "/org/bluez/hci1", "org.bluez.Adapter1").await;
    props_changed(&bluez, "/org/bluez/hci2", "org.bluez.Adapter1").await;
    sentinel(&bluez).await;
    let got = collect(&mut stream).await;
    assert_eq!(got, vec![seen("PropertiesChanged", "/org/bluez/hci2", None)]);
}

struct FakeAdapter(&'static str);

#[zbus::interface(name = "org.bluez.Adapter1")]
impl FakeAdapter {
    #[zbus(property)]
    fn address(&self) -> String {
        self.0.into()
    }
    #[zbus(property)]
    fn powered(&self) -> bool {
        true
    }
}

struct FakeDevice;

#[zbus::interface(name = "org.bluez.Device1")]
impl FakeDevice {
    #[zbus(property)]
    fn address(&self) -> String {
        "AA:BB:CC:DD:EE:FF".into()
    }
}
