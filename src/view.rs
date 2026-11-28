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

//! Per-connection adapter visibility for the upstream→client relay.
//!
//! The shared allow-list ([`crate::filter::SharedFilter`]) is
//! maintained by the adapter watcher on its *own* upstream
//! connection, in response to the same `InterfacesAdded` /
//! `InterfacesRemoved` signals the relay is filtering. Judging those
//! signals against that list therefore races its update:
//!
//!   * **Removal.** The kernel adapter is already gone when the
//!     watcher sees the first signal of BlueZ's removal burst, so the
//!     list empties while the rest of the burst (device removals,
//!     `PropertiesChanged` on the adapter, the adapter's own
//!     `InterfacesRemoved`) is still in flight to the client, and is
//!     dropped.
//!   * **Re-add.** The relay judges the adapter's `InterfacesAdded`
//!     a fraction of a millisecond before the watcher publishes the
//!     adapter, and drops it.
//!
//! A client that tracks adapters from those signals (Bleak does, and
//! never re-reads `GetManagedObjects`) is then left with a stale
//! adapter that never went away, or with no adapter at all.
//!
//! [`AdapterView`] instead keeps, for one client connection, the set
//! of adapter paths that are visible to *that* connection, driven by
//! the ordered message stream the connection receives:
//!
//!   * an adapter's `InterfacesAdded` (and its entry in a
//!     `GetManagedObjects` reply) is judged by the `Address` in its
//!     own `org.bluez.Adapter1` payload against the configured MACs,
//!     so a re-added adapter is visible from its very first signal,
//!     and a *different* adapter that takes the old `hciN` stays
//!     hidden even while the shared list still names that path;
//!   * an adapter stays visible until its own `InterfacesRemoved`
//!     (with `org.bluez.Adapter1`) has been forwarded, so the client
//!     receives the whole removal burst.
//!
//! The shared list still feeds in, because a client only receives
//! the signals its match rules ask for: one that never subscribed to
//! `ObjectManager` signals would otherwise never learn of a re-added
//! adapter, or keep an old adapter's path visible after another
//! adapter took it. So:
//!
//!   * a path the shared list *adds* becomes visible at once;
//!   * a path the shared list *drops* stays visible for
//!     [`ORPHAN_GRACE`] (long enough for the rest of a removal burst
//!     to arrive) or until the stream removes it, whichever is first.
//!
//! Method calls (client→upstream) still use the shared list directly;
//! a brief `AccessDenied` around a replug is harmless.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::filter::FilterConfig;

/// How long a path the shared allow-list has dropped stays visible
/// to a connection that has not (yet) seen the adapter's own
/// `InterfacesRemoved`. BlueZ emits a removal burst within about a
/// millisecond, and the grace only starts when the relay processes
/// its next message after the drop, so this is a wide margin for the
/// burst. It also bounds how long an old path stays visible to a
/// client that is not subscribed to `ObjectManager` signals, in case
/// a different adapter takes it over.
pub const ORPHAN_GRACE: Duration = Duration::from_secs(2);

const BLUEZ_PREFIX: &str = "/org/bluez/";

/// The adapter path (`/org/bluez/hciN`) that `path` is at or under,
/// or `None` for paths outside any adapter subtree (`/`, `/org/bluez`
/// itself, other services).
pub fn adapter_of(path: &str) -> Option<&str> {
    let rest = path.strip_prefix(BLUEZ_PREFIX)?;
    if rest.is_empty() {
        return None;
    }
    let end = rest.find('/').map_or(path.len(), |i| BLUEZ_PREFIX.len() + i);
    Some(&path[..end])
}

/// True if `path` is an adapter object itself (`/org/bluez/hciN`).
pub fn is_adapter_path(path: &str) -> bool {
    adapter_of(path) == Some(path)
}

/// One client connection's adapter visibility. Owned by that
/// connection's upstream→client relay task; see the module docs.
#[derive(Debug)]
pub struct AdapterView {
    /// Configured adapter MACs. Empty: adapters can't be judged by
    /// `Address`, so the view falls back to its current visibility.
    macs: Vec<String>,
    /// The shared config this view last synced with.
    global: Arc<FilterConfig>,
    /// Adapter paths visible to this connection. Ignored while
    /// `global` is pass-through.
    visible: HashSet<String>,
    /// Visible adapter paths the shared list has dropped but the
    /// stream has not removed yet, with when this view noticed.
    orphaned: HashMap<String, Instant>,
}

impl AdapterView {
    /// Seed from the shared config as of connect time.
    pub fn new(macs: &[String], global: Arc<FilterConfig>) -> Self {
        let visible = global
            .bluez_allowed_adapter_paths
            .iter()
            .flatten()
            .cloned()
            .collect();
        Self {
            macs: macs.to_vec(),
            global,
            visible,
            orphaned: HashMap::new(),
        }
    }

    /// BlueZ filtering is off: everything is visible.
    pub fn is_pass_through(&self) -> bool {
        self.global.bluez_allowed_adapter_paths.is_none()
    }

    /// Fold in the shared config, then expire orphans. Call once per
    /// relayed message, before judging it. Changes are applied
    /// edge-triggered (only when the shared config has changed since
    /// the last sync), so a stale shared list can't resurrect a path
    /// the stream has since removed.
    pub fn sync(&mut self, global: Arc<FilterConfig>, now: Instant) {
        if !Arc::ptr_eq(&self.global, &global) {
            match (
                &self.global.bluez_allowed_adapter_paths,
                &global.bluez_allowed_adapter_paths,
            ) {
                (_, None) => {
                    self.visible.clear();
                    self.orphaned.clear();
                }
                (None, Some(new)) => {
                    self.visible = new.iter().cloned().collect();
                    self.orphaned.clear();
                }
                (Some(old), Some(new)) => {
                    for p in new.iter().filter(|p| !old.contains(p)) {
                        self.orphaned.remove(p);
                        self.visible.insert(p.clone());
                    }
                    for p in old.iter().filter(|p| !new.contains(p)) {
                        if self.visible.contains(p) {
                            self.orphaned.entry(p.clone()).or_insert(now);
                        }
                    }
                }
            }
            self.global = global;
        }
        let visible = &mut self.visible;
        self.orphaned.retain(|p, since| {
            let keep = now.saturating_duration_since(*since) < ORPHAN_GRACE;
            if !keep {
                visible.remove(p);
            }
            keep
        });
    }

    /// True if `path` should be shown to this connection: outside any
    /// adapter subtree, or at/under a visible adapter.
    pub fn is_path_visible(&self, path: &str) -> bool {
        if self.is_pass_through() {
            return true;
        }
        match adapter_of(path) {
            None => true,
            Some(adapter) => self.visible.contains(adapter),
        }
    }

    /// An `InterfacesAdded` announcing `org.bluez.Adapter1` at
    /// `adapter`, carrying `address`. Returns whether to forward it.
    /// A matching adapter becomes visible (cancelling any orphan
    /// timer: it is back); any other adapter at that path becomes
    /// hidden, whatever the shared list says.
    pub fn adapter_added(&mut self, adapter: &str, address: Option<&str>) -> bool {
        let ours = self.judge(adapter, address);
        self.orphaned.remove(adapter);
        self.set_visible(adapter, ours);
        ours
    }

    /// `adapter` appears with `org.bluez.Adapter1` in a
    /// `GetManagedObjects` reply. Like [`Self::adapter_added`], except
    /// that a matching adapter keeps any orphan timer running: the
    /// reply is a snapshot that may predate a removal the shared list
    /// has already seen, and a client that isn't subscribed to
    /// `InterfacesRemoved` would otherwise keep the path visible
    /// indefinitely.
    pub fn adapter_listed(&mut self, adapter: &str, address: Option<&str>) -> bool {
        let ours = self.judge(adapter, address);
        if !ours {
            self.orphaned.remove(adapter);
        }
        self.set_visible(adapter, ours);
        ours
    }

    /// The adapter's own `InterfacesRemoved` (with
    /// `org.bluez.Adapter1`) has been judged; it is gone.
    pub fn adapter_removed(&mut self, adapter: &str) {
        self.orphaned.remove(adapter);
        self.visible.remove(adapter);
    }

    fn judge(&self, adapter: &str, address: Option<&str>) -> bool {
        if self.is_pass_through() {
            return true;
        }
        match address {
            Some(a) if !self.macs.is_empty() => {
                self.macs.iter().any(|m| m.eq_ignore_ascii_case(a))
            }
            // No MACs configured (filter given as paths) or no
            // Address in the payload: nothing to judge by, keep the
            // current visibility.
            _ => self.visible.contains(adapter),
        }
    }

    fn set_visible(&mut self, adapter: &str, visible: bool) {
        if self.is_pass_through() {
            return;
        }
        if visible {
            self.visible.insert(adapter.to_owned());
        } else {
            self.visible.remove(adapter);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const OURS: &str = "AA:BB:CC:DD:EE:01";
    const FOREIGN: &str = "AA:BB:CC:DD:EE:02";
    const HCI1: &str = "/org/bluez/hci1";
    const HCI2: &str = "/org/bluez/hci2";

    fn allow(paths: &[&str]) -> Arc<FilterConfig> {
        Arc::new(FilterConfig::bluez_allow(
            paths.iter().map(|s| s.to_string()).collect(),
        ))
    }

    fn view(paths: &[&str]) -> AdapterView {
        AdapterView::new(&[OURS.to_string()], allow(paths))
    }

    #[test]
    fn adapter_of_extracts_first_component() {
        assert_eq!(adapter_of("/org/bluez/hci1"), Some("/org/bluez/hci1"));
        assert_eq!(adapter_of("/org/bluez/hci1/dev_AA/service0001"), Some("/org/bluez/hci1"));
        assert_eq!(adapter_of("/org/bluez"), None);
        assert_eq!(adapter_of("/org/bluez/"), None);
        assert_eq!(adapter_of("/"), None);
        assert_eq!(adapter_of("/org/bluezz/hci1"), None);
        assert!(is_adapter_path(HCI1));
        assert!(!is_adapter_path("/org/bluez/hci1/dev_AA"));
    }

    #[test]
    fn seeds_from_shared_list() {
        let v = view(&[HCI1]);
        assert!(v.is_path_visible(HCI1));
        assert!(v.is_path_visible("/org/bluez/hci1/dev_AA"));
        assert!(!v.is_path_visible(HCI2));
        // hci10 is a different adapter, not a descendant of hci1.
        assert!(!v.is_path_visible("/org/bluez/hci10"));
        assert!(v.is_path_visible("/org/bluez"));
        assert!(v.is_path_visible("/com/example"));
    }

    #[test]
    fn empty_shared_list_hides_every_adapter() {
        let v = view(&[]);
        assert!(!v.is_path_visible(HCI1));
        assert!(!v.is_path_visible(HCI2));
        assert!(v.is_path_visible("/org/bluez"));
    }

    #[test]
    fn pass_through_shows_everything() {
        let mut v = AdapterView::new(&[], Arc::new(FilterConfig::pass_through()));
        assert!(v.is_path_visible(HCI1));
        assert!(v.adapter_added(HCI2, Some(FOREIGN)));
        v.adapter_removed(HCI2);
        assert!(v.is_path_visible(HCI2));
    }

    /// The incident's removal half: the shared list empties before
    /// the burst has been relayed. The adapter stays visible until
    /// its own removal, then is hidden at once.
    #[test]
    fn early_shared_drop_keeps_adapter_until_stream_removes_it() {
        let t0 = Instant::now();
        let mut v = view(&[HCI1]);
        v.sync(allow(&[]), t0);
        assert!(v.is_path_visible("/org/bluez/hci1/dev_AA"), "device removal must pass");
        assert!(v.is_path_visible(HCI1), "adapter removal must pass");
        v.adapter_removed(HCI1);
        assert!(!v.is_path_visible(HCI1));
        // Nothing left to expire.
        v.sync(allow(&[]), t0 + ORPHAN_GRACE * 2);
        assert!(!v.is_path_visible(HCI1));
    }

    /// The incident's re-add half: the adapter's `InterfacesAdded`
    /// arrives while the shared list is still empty.
    #[test]
    fn readd_with_matching_address_is_visible_ahead_of_shared_list() {
        let t0 = Instant::now();
        let mut v = view(&[HCI1]);
        v.sync(allow(&[]), t0);
        v.adapter_removed(HCI1);
        assert!(v.adapter_added(HCI1, Some(&OURS.to_lowercase())), "MAC match is case-insensitive");
        assert!(v.is_path_visible("/org/bluez/hci1/dev_BB"));
        // The shared list never catches up (watcher broken, say):
        // the stream's word stands.
        v.sync(allow(&[]), t0 + ORPHAN_GRACE * 2);
        assert!(v.is_path_visible(HCI1));
    }

    #[test]
    fn foreign_adapter_is_hidden_even_when_shared_list_names_its_path() {
        let mut v = view(&[HCI1]);
        v.adapter_removed(HCI1);
        assert!(!v.adapter_added(HCI1, Some(FOREIGN)));
        assert!(!v.is_path_visible(HCI1));
        assert!(!v.is_path_visible("/org/bluez/hci1/dev_CC"));
        // Even without a removal first (missed, or never sent).
        let mut v = view(&[HCI1]);
        assert!(!v.adapter_added(HCI1, Some(FOREIGN)));
        assert!(!v.is_path_visible(HCI1));
    }

    /// A client not subscribed to ObjectManager signals never sees
    /// the removal; the shared list's drop takes effect after the
    /// grace, so an adapter that later takes the path stays hidden.
    #[test]
    fn shared_drop_takes_effect_after_grace_without_stream_removal() {
        let t0 = Instant::now();
        let mut v = view(&[HCI1]);
        v.sync(allow(&[]), t0);
        v.sync(allow(&[]), t0 + ORPHAN_GRACE / 2);
        assert!(v.is_path_visible(HCI1), "still within grace");
        v.sync(allow(&[]), t0 + ORPHAN_GRACE);
        assert!(!v.is_path_visible(HCI1), "grace expired");
    }

    /// The grace counts from when the view noticed the drop (its next
    /// message), not from a later sync with the same config.
    #[test]
    fn grace_is_not_restarted_by_later_syncs() {
        let t0 = Instant::now();
        let mut v = view(&[HCI1]);
        let empty = allow(&[]);
        v.sync(empty.clone(), t0);
        v.sync(empty.clone(), t0 + ORPHAN_GRACE / 2);
        v.sync(allow(&[]), t0 + ORPHAN_GRACE / 2); // same contents, new Arc
        v.sync(empty, t0 + ORPHAN_GRACE);
        assert!(!v.is_path_visible(HCI1));
    }

    #[test]
    fn shared_add_takes_effect_at_once_and_cancels_orphan() {
        let t0 = Instant::now();
        let mut v = view(&[HCI1]);
        v.sync(allow(&[]), t0);
        v.sync(allow(&[HCI1]), t0 + ORPHAN_GRACE / 2);
        v.sync(allow(&[HCI1]), t0 + ORPHAN_GRACE * 2);
        assert!(v.is_path_visible(HCI1));
        // A path the client never heard about via the stream (not
        // subscribed) still appears once the watcher publishes it.
        v.sync(allow(&[HCI1, HCI2]), t0 + ORPHAN_GRACE * 2);
        assert!(v.is_path_visible(HCI2));
    }

    /// Edge-triggered: the stream removed the adapter; a later sync
    /// with a stale shared list that still names it must not bring
    /// it back.
    #[test]
    fn stale_shared_list_does_not_resurrect_removed_adapter() {
        let t0 = Instant::now();
        let shared = allow(&[HCI1]);
        let mut v = AdapterView::new(&[OURS.to_string()], shared.clone());
        v.adapter_removed(HCI1);
        v.sync(shared, t0);
        assert!(!v.is_path_visible(HCI1));
    }

    #[test]
    fn listed_adapter_keeps_orphan_timer_running() {
        let t0 = Instant::now();
        let mut v = view(&[HCI1]);
        v.sync(allow(&[]), t0);
        assert!(v.adapter_listed(HCI1, Some(OURS)));
        v.sync(allow(&[]), t0 + ORPHAN_GRACE);
        assert!(!v.is_path_visible(HCI1), "GMO snapshot must not cancel the grace");
        // While a signal re-add does cancel it.
        let mut v = view(&[HCI1]);
        v.sync(allow(&[]), t0);
        assert!(v.adapter_added(HCI1, Some(OURS)));
        v.sync(allow(&[]), t0 + ORPHAN_GRACE);
        assert!(v.is_path_visible(HCI1));
    }

    #[test]
    fn listed_adapter_judged_by_address() {
        let mut v = view(&[HCI1]);
        assert!(!v.adapter_listed(HCI1, Some(FOREIGN)));
        assert!(v.adapter_listed(HCI2, Some(OURS)));
        assert!(!v.is_path_visible(HCI1));
        assert!(v.is_path_visible(HCI2));
    }

    #[test]
    fn without_macs_or_address_falls_back_to_current_visibility() {
        let mut v = AdapterView::new(&[], allow(&[HCI1]));
        assert!(v.adapter_added(HCI1, Some(FOREIGN)));
        assert!(!v.adapter_added(HCI2, Some(OURS)));
        let mut v = view(&[HCI1]);
        assert!(v.adapter_added(HCI1, None));
        assert!(!v.adapter_added(HCI2, None));
    }
}
