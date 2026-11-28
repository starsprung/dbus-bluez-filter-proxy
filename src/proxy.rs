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

//! TCP-style relay between a downstream client and an upstream
//! D-Bus daemon, with a transparent SASL phase.
//!
//! Lifecycle of a client:
//!   1. Accept on the listen socket.
//!   2. Read kernel-attested peer uid via SO_PEERCRED. Reject early
//!      if it doesn't match the configured `peer_uid` — guards
//!      against another local user dialling the proxy socket.
//!   3. Connect to the upstream socket and send `\0` plus
//!      `SCM_CREDENTIALS` carrying the proxy's own creds (libdbus
//!      convention; dbus-daemon validates the ancillary creds against
//!      its allow-list before any AUTH bytes are read).
//!   4. Consume — and drop — the leading `\0` byte the downstream
//!      client must send. Its purpose is to ride along with peer
//!      credentials, but those credentials terminate at the proxy;
//!      upstream sees the proxy's creds, set in step 3, instead.
//!   5. Run a bidirectional byte-shuttle between client and upstream.
//!      Forward each `\r\n`-terminated SASL line in both directions
//!      until the line `BEGIN\r\n` is seen from the client. That line
//!      is forwarded too; anything in the same buffer past `BEGIN\r\n`
//!      is the post-SASL carryover (sd-bus's pipelined fast-path packs
//!      `BEGIN` and the first message into one syscall). Lines are
//!      forwarded verbatim with one exception: the uid the client
//!      claims in `AUTH EXTERNAL` (or the follow-up `DATA`) is replaced
//!      with the proxy's own, because upstream validates it against
//!      the proxy's `SO_PEERCRED`, not the client's.
//!   6. Spawn two tasks: client→upstream and upstream→client. Each
//!      task parses message headers so the BlueZ filter rules can
//!      apply (method-call denial, GMO/Introspect response rewriting,
//!      signal filtering); message bodies that aren't being rewritten
//!      pass through untouched. Client→upstream judges against the
//!      shared allow-list; upstream→client against a per-connection
//!      [`AdapterView`] that follows the connection's own ordered
//!      signal stream (see [`crate::view`] for why).
//!   7. When either direction ends (peer EOF or error), abort the
//!      other and close both sockets, so a client disconnect is
//!      visible upstream and an upstream disconnect is visible to the
//!      client.
//!
//! Why transparent SASL forwarding rather than re-implementing the
//! handshake locally: the SASL `OK <guid>` line carries the upstream
//! daemon's bus GUID, and `NEGOTIATE_UNIX_FD` negotiates a real
//! capability between client and daemon. Re-implementing locally
//! means inventing a fake GUID and choosing a hard-coded answer to
//! `NEGOTIATE_UNIX_FD` that may not match upstream's truth — strict
//! clients (dbus-fast, used by `bleak`) treat any reply other than
//! `AGREE_UNIX_FD` as auth failure, so a hard-coded `ERROR` breaks
//! them outright. Forwarding keeps upstream's answers authoritative.
//!
//! Per-client failures don't tear down the listener; one bad client
//! disconnects and we keep accepting.

use std::os::fd::AsFd;
use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{Context, Result};
use tokio::io::AsyncWriteExt;
use tokio::net::{UnixListener, UnixStream};
use tracing::{debug, error, info};

use crate::fdstream::FdStream;
use crate::filter::{Decision, MethodCallInfo, SharedFilter};
use crate::introspect;
use crate::view::{self, AdapterView};
use crate::wire::{self, MessageType};

const OBJECT_MANAGER: &str = "org.freedesktop.DBus.ObjectManager";
const ADAPTER1: &str = "org.bluez.Adapter1";

/// Body of `InterfacesAdded` past the object path, and the value
/// type of a `GetManagedObjects` reply: interface → property → value.
type InterfacesAndProperties =
    std::collections::HashMap<String, std::collections::HashMap<String, zbus::zvariant::OwnedValue>>;

/// Tracked outgoing method calls whose replies we want to rewrite.
/// Keyed by request serial; the variant carries any per-call state
/// the rewriter needs (e.g. the path that was introspected, so the
/// XML-filter can compute child paths).
#[derive(Debug, Clone)]
enum TrackedCall {
    GetManagedObjects,
    Introspect { object_path: String },
}

#[derive(Debug, Clone)]
pub struct ProxyConfig {
    pub listen: PathBuf,
    pub upstream: PathBuf,
    /// Expected peer uid for downstream SASL EXTERNAL. Tests pass the
    /// running uid; production callers pass whatever uid the owning
    /// container is expected to connect as.
    pub peer_uid: u32,
    /// BlueZ filter rules. Wrapped in an `Arc<ArcSwap<_>>` so the
    /// adapter watcher can publish updates (e.g. when a MAC's hciN
    /// changes after an unplug/replug) and in-flight relay tasks
    /// pick up the new allow-list lock-free on their next message.
    /// Default (`None`) = full pass-through.
    pub filter: SharedFilter,
    /// Configured adapter MACs (`--bluez-allow-mac`). The upstream→
    /// client relay uses them to judge an adapter by the `Address` in
    /// its own `InterfacesAdded` / `GetManagedObjects` payload, rather
    /// than by `filter`, which the adapter watcher updates
    /// asynchronously and so lags the signal stream (see
    /// [`crate::view`]). Empty: adapters are judged by `filter` alone.
    pub bluez_allow_macs: Vec<String>,
}

pub struct Proxy {
    listener: UnixListener,
    cfg: Arc<ProxyConfig>,
}

impl Proxy {
    /// Bind the listen socket. Caller owns the returned [`Proxy`] and
    /// drives it with [`Self::run`].
    pub async fn bind(cfg: ProxyConfig) -> Result<Self> {
        // Best-effort cleanup: stale socket files from prior runs would
        // make bind() fail with EADDRINUSE. Production has a privileged
        // ExecStartPre to handle this; tests get the same behaviour.
        let _ = tokio::fs::remove_file(&cfg.listen).await;
        let listener = UnixListener::bind(&cfg.listen)
            .with_context(|| format!("bind {}", cfg.listen.display()))?;
        Ok(Self {
            listener,
            cfg: Arc::new(cfg),
        })
    }

    /// Accept loop. Spawns a task per inbound connection; runs until
    /// the listener errors out.
    pub async fn run(self) -> Result<()> {
        loop {
            let (client, _) = match self.listener.accept().await {
                Ok(p) => p,
                Err(e) => {
                    error!("accept failed: {e}");
                    return Err(e.into());
                }
            };
            let cfg = Arc::clone(&self.cfg);
            tokio::spawn(async move {
                if let Err(e) = handle_client(client, cfg).await {
                    debug!("client session ended: {e:#}");
                }
            });
        }
    }
}

async fn handle_client(mut client: UnixStream, cfg: Arc<ProxyConfig>) -> Result<()> {
    // Validate peer uid via SO_PEERCRED before any bytes flow. Done
    // here rather than as part of SASL because the SASL phase is
    // forwarded transparently to upstream — this is the proxy's only
    // independent authorization decision.
    let observed_uid = peer_uid(&client).context("read SO_PEERCRED on client socket")?;
    if observed_uid != cfg.peer_uid {
        anyhow::bail!(
            "peer uid mismatch: SO_PEERCRED reports {observed_uid}, configured {}",
            cfg.peer_uid
        );
    }

    // Connect upstream and emit the proxy's own `\0` + SCM_CREDENTIALS
    // greeting. dbus-daemon reads ancillary creds on the leading NUL
    // and uses them as the kernel-attested identity for the
    // upstream-side SASL EXTERNAL exchange.
    let upstream_path = cfg.upstream.clone();
    let std_upstream =
        tokio::task::spawn_blocking(move || -> Result<std::os::unix::net::UnixStream> {
            sync_connect_upstream_with_creds(&upstream_path)
        })
        .await
        .context("spawn_blocking upstream connect")??;
    std_upstream.set_nonblocking(true).context("set nonblocking")?;
    let mut upstream = UnixStream::from_std(std_upstream)
        .context("std -> tokio UnixStream conversion")?;

    // Run the SASL phase transparently. Drops the client's leading
    // NUL (the proxy already sent its own upstream), then byte-
    // shuttles SASL lines until `BEGIN\r\n` is forwarded upstream.
    let carryover = forward_sasl(&mut client, &mut upstream)
        .await
        .context("transparent SASL forwarding")?;
    if std::env::var("DBUS_FILTER_PROXY_DEBUG").is_ok() {
        eprintln!("[proxy] SASL forwarded, carryover len={}", carryover.len());
    }
    info!("SASL handshake forwarded (peer uid {})", cfg.peer_uid);

    // Convert each tokio UnixStream into an FdStream so the
    // message-aware relay can use recvmsg/sendmsg (and therefore
    // preserve SCM_RIGHTS ancillary data carrying file descriptors).
    // Plain tokio reads silently discard ancillary data — which
    // would drop the FDs BlueZ returns from AcquireWrite /
    // AcquireNotify, so bleak's GATT fast path needs this.
    let client_std = client
        .into_std()
        .context("convert tokio client UnixStream to std")?;
    let upstream_std = upstream
        .into_std()
        .context("convert tokio upstream UnixStream to std")?;
    // tokio::net::UnixStream::into_std() doesn't guarantee O_NONBLOCK
    // survives the conversion. AsyncFd assumes nonblocking, so set
    // it explicitly here.
    client_std
        .set_nonblocking(true)
        .context("set_nonblocking on client std stream")?;
    upstream_std
        .set_nonblocking(true)
        .context("set_nonblocking on upstream std stream")?;
    let c_stream = std::sync::Arc::new(
        FdStream::new(client_std.into()).context("wrap client fd in FdStream")?,
    );
    let u_stream = std::sync::Arc::new(
        FdStream::new(upstream_std.into()).context("wrap upstream fd in FdStream")?,
    );
    // Per-side send locks. SOCK_STREAM `sendmsg` is not atomic for
    // arbitrary-sized writes — two concurrent senders on the same
    // socket can interleave bytes mid-message, which the receiver
    // would then misparse as garbage. The lock guarantees each
    // logical message (its bytes + paired FDs) goes out atomically.
    // c-send is shared by both relay tasks (forwarding + deny-replies);
    // u-send only relay_c2u writes to it, but a lock keeps the API
    // symmetrical and cheap.
    let c_send = Sender {
        stream: std::sync::Arc::clone(&c_stream),
        lock: std::sync::Arc::new(tokio::sync::Mutex::new(())),
    };
    let u_send = Sender {
        stream: std::sync::Arc::clone(&u_stream),
        lock: std::sync::Arc::new(tokio::sync::Mutex::new(())),
    };

    // Hand the carryover bytes (anything past BEGIN that came in the
    // same syscall — common with sd-bus's pipelined fast-path) to
    // upstream before starting the message-aware relay. The SASL
    // forwarder didn't request ancillary data, so any FDs the client
    // pipelined alongside its first message would be lost — but no
    // standard client pipelines FD-bearing messages with the SASL
    // handshake (FDs are GATT-fast-path territory, post-Hello).
    if !carryover.is_empty() {
        u_send
            .send_all(&carryover, &[])
            .await
            .context("forward SASL carryover to upstream")?;
    }

    // Both directions are message-aware.
    //
    // c2u (client -> upstream): read full messages, parse headers,
    // ask the filter; forward, or synthesize an AccessDenied reply
    // back to the client.
    //
    // u2c (upstream -> client): same shape; on a `GetManagedObjects`
    // method_return whose reply_serial we tracked, parse the body
    // dict and strip hidden adapter paths before forwarding.
    // On `InterfacesAdded`/`InterfacesRemoved` signals from
    // `org.freedesktop.DBus.ObjectManager`, parse the first body
    // argument (the announced object path) and drop the message
    // entirely if that path is hidden. "Hidden" here is this
    // connection's [`AdapterView`], not the shared list.
    let debug = std::env::var("DBUS_FILTER_PROXY_DEBUG").is_ok();
    let filter = Arc::clone(&cfg.filter);
    let inflight = std::sync::Arc::new(tokio::sync::Mutex::new(
        std::collections::HashMap::<u32, TrackedCall>::new(),
    ));

    let c_stream_for_c2u = std::sync::Arc::clone(&c_stream);
    let u_send_for_c2u = u_send.clone();
    let c_send_for_c2u = c_send.clone();
    let inflight_for_c2u = std::sync::Arc::clone(&inflight);
    let filter_for_c2u = Arc::clone(&filter);
    let c2u = tokio::spawn(async move {
        relay_c2u(
            c_stream_for_c2u,
            u_send_for_c2u,
            c_send_for_c2u,
            inflight_for_c2u,
            filter_for_c2u,
            debug,
        )
        .await
    });

    let u_stream_for_u2c = std::sync::Arc::clone(&u_stream);
    let macs = cfg.bluez_allow_macs.clone();
    let u2c = tokio::spawn(async move {
        relay_u2c(u_stream_for_u2c, c_send, inflight, filter, macs, debug).await
    });

    // Whichever direction finishes first (peer EOF, I/O error, or an
    // unparseable frame), the session is over: abort the other one.
    // Dropping a `JoinHandle` only *detaches* its task, and the
    // surviving relay holds `Arc<FdStream>` handles to both sockets,
    // so without the abort neither socket closes. dbus-daemon then
    // never sees the client leave — BlueZ never gets the
    // `NameOwnerChanged` that tears down that client's agents,
    // advertisements, GATT applications and device connections — and
    // in the other direction an idle client never sees upstream go
    // away. Aborting drops the last Arcs, which closes both fds.
    let mut c2u = c2u;
    let mut u2c = u2c;
    tokio::select! {
        r = &mut c2u => if debug { eprintln!("[proxy] c2u exit: {r:?}"); },
        r = &mut u2c => if debug { eprintln!("[proxy] u2c exit: {r:?}"); },
    }
    c2u.abort();
    u2c.abort();
    Ok(())
}

/// Locked send half of an [`FdStream`]. `Clone` produces a new
/// handle to the same socket and the same lock — multiple tasks
/// sharing one `Sender` will serialize their `send_all` calls.
#[derive(Clone)]
struct Sender {
    stream: std::sync::Arc<FdStream>,
    lock: std::sync::Arc<tokio::sync::Mutex<()>>,
}

impl Sender {
    async fn send_all(
        &self,
        buf: &[u8],
        fds: &[std::os::fd::BorrowedFd<'_>],
    ) -> std::io::Result<()> {
        let _g = self.lock.lock().await;
        self.stream.send_all(buf, fds).await
    }
}

/// Message-aware client -> upstream relay.
///
/// `inflight` records outgoing method-call serials whose replies
/// the proxy needs to rewrite or post-process — `GetManagedObjects`
/// (subtree splice) and `Introspect` (XML node strip).
///
/// FDs delivered alongside any message ride through to upstream as
/// `SCM_RIGHTS` ancillary data, paired with their original message's
/// bytes. Denied calls' FDs are dropped (closed) here.
async fn relay_c2u(
    c_stream: std::sync::Arc<FdStream>,
    u_send: Sender,
    c_send: Sender,
    inflight: std::sync::Arc<tokio::sync::Mutex<std::collections::HashMap<u32, TrackedCall>>>,
    filter: SharedFilter,
    debug: bool,
) -> std::io::Result<()> {
    let mut accum: Vec<u8> = Vec::with_capacity(4096);
    let mut accum_fds: std::collections::VecDeque<std::os::fd::OwnedFd> =
        std::collections::VecDeque::new();
    let mut tmp = [0u8; 4096];
    loop {
        // Make sure we have at least one full message in `accum`.
        let total_len = loop {
            if accum.len() >= wire::FIXED_HEADER_LEN {
                match wire::peek_message_size(&accum[..wire::FIXED_HEADER_LEN]) {
                    Ok(n) if accum.len() >= n => break n,
                    Ok(_) => {} // need more bytes for full message
                    Err(e) => {
                        if debug {
                            eprintln!("[proxy] c->u peek err: {e}");
                        }
                        return Ok(());
                    }
                }
            }
            let (n, fds) = c_stream.recv(&mut tmp).await?;
            if n == 0 {
                return Ok(());
            }
            accum.extend_from_slice(&tmp[..n]);
            accum_fds.extend(fds);
        };

        let msg_bytes: Vec<u8> = accum.drain(..total_len).collect();
        let header = match wire::parse(&msg_bytes) {
            Ok(h) => h,
            Err(e) => {
                if debug {
                    eprintln!("[proxy] c->u parse err: {e}; forwarding raw");
                }
                u_send.send_all(&msg_bytes, &[]).await?;
                continue;
            }
        };

        // Take this message's fds off the front of the queue. dbus's
        // SASL pairs SCM_RIGHTS with the first byte of the sendmsg
        // that contains the message; receiver-side, we accumulate
        // FDs in arrival order and consume `unix_fds` worth per
        // message header.
        let fds_for_msg = take_fds(&mut accum_fds, header.unix_fds as usize, debug, "c2u");

        // Snapshot the filter for the lifetime of this message. The
        // watcher may ArcSwap a new config in between iterations,
        // which is what makes MAC→hciN re-resolution take effect
        // without restarting the proxy.
        let filter_snapshot = filter.load_full();
        match header.msg_type {
            MessageType::MethodCall => {
                let info = MethodCallInfo {
                    serial: header.serial,
                    destination: header.destination.as_deref(),
                    path: header.path.as_deref().unwrap_or(""),
                    sender: header.sender.as_deref(),
                };
                match filter_snapshot.check_method_call(info) {
                    Decision::Forward => {
                        // Track method calls whose replies we want
                        // to rewrite on the way back. Only for
                        // org.bluez — non-bluez calls pass-through
                        // unmodified. Two cases today:
                        //
                        //   GetManagedObjects: strip disallowed
                        //   adapter entries from the dict.
                        //
                        //   Introspect: strip disallowed `<node>`
                        //   children from the XML.
                        if header.destination.as_deref() == Some("org.bluez") {
                            let kind = match (
                                header.interface.as_deref(),
                                header.member.as_deref(),
                            ) {
                                (
                                    Some("org.freedesktop.DBus.ObjectManager"),
                                    Some("GetManagedObjects"),
                                ) => Some(TrackedCall::GetManagedObjects),
                                (
                                    Some("org.freedesktop.DBus.Introspectable"),
                                    Some("Introspect"),
                                )
                                // libdbus also accepts Introspect on
                                // calls that omit the interface field.
                                | (None, Some("Introspect")) => header
                                    .path
                                    .clone()
                                    .map(|p| TrackedCall::Introspect { object_path: p }),
                                _ => None,
                            };
                            if let Some(k) = kind {
                                inflight.lock().await.insert(header.serial, k);
                            }
                        }
                        let borrowed: Vec<std::os::fd::BorrowedFd> =
                            fds_for_msg.iter().map(|f| f.as_fd()).collect();
                        u_send.send_all(&msg_bytes, &borrowed).await?;
                    }
                    Decision::DenyMethodCall { .. } => {
                        if debug {
                            eprintln!(
                                "[proxy] DENY {} {}.{}",
                                header.path.as_deref().unwrap_or(""),
                                header.interface.as_deref().unwrap_or(""),
                                header.member.as_deref().unwrap_or("")
                            );
                        }
                        // The denied call's FDs are dropped here:
                        // `fds_for_msg` goes out of scope at the end
                        // of this match arm and the OwnedFds close.
                        let reply = build_access_denied_error(&msg_bytes)?;
                        c_send.send_all(&reply, &[]).await?;
                    }
                }
            }
            _ => {
                // Method returns / errors / signals from the client
                // pass through untouched; the filter rules only
                // apply to upstream-sourced traffic on the return path.
                let borrowed: Vec<std::os::fd::BorrowedFd> =
                    fds_for_msg.iter().map(|f| f.as_fd()).collect();
                u_send.send_all(&msg_bytes, &borrowed).await?;
            }
        }
    }
}

/// Pop `n` FDs off the front of a recv-side queue. Logs on debug if
/// the queue is short of what the message claims (would mean the
/// peer mis-counted UNIX_FDS, or a previous recvmsg got a control-
/// buffer overflow). The returned `Vec` owns its FDs; dropping it
/// closes them.
fn take_fds(
    queue: &mut std::collections::VecDeque<std::os::fd::OwnedFd>,
    n: usize,
    debug: bool,
    dir: &str,
) -> Vec<std::os::fd::OwnedFd> {
    let mut out = Vec::with_capacity(n);
    for _ in 0..n {
        match queue.pop_front() {
            Some(f) => out.push(f),
            None => {
                if debug {
                    eprintln!(
                        "[proxy] {dir} message claims {n} fds but only {} available",
                        out.len()
                    );
                }
                break;
            }
        }
    }
    out
}

/// Message-aware upstream -> client relay.
///
/// Visibility is judged against this connection's [`AdapterView`],
/// seeded from the shared filter when the task starts and kept in
/// step with the messages relayed here (see [`crate::view`]).
///
///   * `GetManagedObjects` method returns whose `reply_serial`
///     matches an `inflight` entry: judge listed adapters by their
///     `Address`, then splice hidden adapter subtrees out of the
///     outer dict.
///   * `Introspect` replies: strip hidden adapter `<node>`s.
///   * Signals: see [`judge_signal`].
///   * Anything else: forward verbatim.
///
/// FDs from upstream (e.g. `AcquireWrite`/`AcquireNotify` GATT
/// fast-path returns) ride along to the client as `SCM_RIGHTS`
/// ancillary data paired with their original message. Dropped
/// signals' FDs are closed.
async fn relay_u2c(
    u_stream: std::sync::Arc<FdStream>,
    c_send: Sender,
    inflight: std::sync::Arc<tokio::sync::Mutex<std::collections::HashMap<u32, TrackedCall>>>,
    filter: SharedFilter,
    macs: Vec<String>,
    debug: bool,
) -> std::io::Result<()> {
    let mut accum: Vec<u8> = Vec::with_capacity(4096);
    let mut accum_fds: std::collections::VecDeque<std::os::fd::OwnedFd> =
        std::collections::VecDeque::new();
    let mut tmp = [0u8; 4096];
    let mut view = AdapterView::new(&macs, filter.load_full());
    loop {
        let total_len = loop {
            if accum.len() >= wire::FIXED_HEADER_LEN {
                match wire::peek_message_size(&accum[..wire::FIXED_HEADER_LEN]) {
                    Ok(n) if accum.len() >= n => break n,
                    Ok(_) => {}
                    Err(e) => {
                        if debug {
                            eprintln!("[proxy] u->c peek err: {e}");
                        }
                        return Ok(());
                    }
                }
            }
            let (n, fds) = u_stream.recv(&mut tmp).await?;
            if n == 0 {
                return Ok(());
            }
            accum.extend_from_slice(&tmp[..n]);
            accum_fds.extend(fds);
        };

        let msg_bytes: Vec<u8> = accum.drain(..total_len).collect();
        let header = match wire::parse(&msg_bytes) {
            Ok(h) => h,
            Err(e) => {
                if debug {
                    eprintln!("[proxy] u->c parse err: {e}; forwarding raw");
                }
                c_send.send_all(&msg_bytes, &[]).await?;
                continue;
            }
        };

        // Take this message's FDs whether or not we're going to
        // forward it — that keeps `accum_fds` aligned with the
        // remaining byte stream. Dropped messages' FDs are closed
        // when `fds_for_msg` falls out of scope below.
        let fds_for_msg = take_fds(&mut accum_fds, header.unix_fds as usize, debug, "u2c");

        // Fold in anything the watcher has published since the last
        // message, and expire orphaned paths, before judging this one.
        view.sync(filter.load_full(), std::time::Instant::now());
        let out_bytes: Option<Vec<u8>> = match header.msg_type {
            MessageType::MethodReturn => {
                let tracked = match header.reply_serial {
                    Some(rs) => inflight.lock().await.remove(&rs),
                    None => None,
                };
                match tracked {
                    Some(TrackedCall::GetManagedObjects) => {
                        match rewrite_gmo_reply(&msg_bytes, &mut view, debug) {
                            Ok(rewritten) => {
                                if debug {
                                    eprintln!(
                                        "[proxy] GMO reply rewritten: {} -> {} bytes",
                                        msg_bytes.len(),
                                        rewritten.len()
                                    );
                                }
                                Some(rewritten)
                            }
                            Err(e) => {
                                if debug {
                                    eprintln!("[proxy] GMO rewrite failed ({e}); forwarding raw");
                                }
                                Some(msg_bytes)
                            }
                        }
                    }
                    Some(TrackedCall::Introspect { object_path }) => {
                        match rewrite_introspect_reply(&msg_bytes, &object_path, &view) {
                            Ok(rewritten) => {
                                if debug {
                                    eprintln!(
                                        "[proxy] Introspect({object_path}) reply rewritten: {} -> {} bytes",
                                        msg_bytes.len(),
                                        rewritten.len()
                                    );
                                }
                                Some(rewritten)
                            }
                            Err(e) => {
                                if debug {
                                    eprintln!(
                                        "[proxy] Introspect rewrite failed ({e}); forwarding raw"
                                    );
                                }
                                Some(msg_bytes)
                            }
                        }
                    }
                    None => Some(msg_bytes),
                }
            }
            MessageType::Signal => {
                if judge_signal(&msg_bytes, &header, &mut view, debug) {
                    Some(msg_bytes)
                } else {
                    None
                }
            }
            _ => Some(msg_bytes),
        };

        if let Some(b) = out_bytes {
            let borrowed: Vec<std::os::fd::BorrowedFd> =
                fds_for_msg.iter().map(|f| f.as_fd()).collect();
            c_send.send_all(&b, &borrowed).await?;
        }
        // `fds_for_msg` drops here. If the message was dropped
        // (`out_bytes == None`) its FDs close along with it.
    }
}

/// Decide whether to forward an upstream signal to this connection,
/// updating `view` on adapter lifecycle signals.
///
///   * Any signal whose own PATH header is in a hidden adapter
///     subtree (`PropertiesChanged` on `/org/bluez/hciN`, ...) is
///     dropped.
///   * `ObjectManager.InterfacesAdded` / `InterfacesRemoved` are
///     emitted on a root path but announce an object in their first
///     argument; that object's visibility decides. Two of them change
///     the view:
///       - `InterfacesAdded` announcing `org.bluez.Adapter1` at
///         `/org/bluez/hciN`: judged by that payload's own `Address`
///         ([`AdapterView::adapter_added`]);
///       - `InterfacesRemoved` listing `org.bluez.Adapter1` at
///         `/org/bluez/hciN`: judged by the view as it stands (so the
///         client sees the removal of an adapter it was shown), then
///         the adapter leaves the view.
///   * Anything else is forwarded.
fn judge_signal(
    msg_bytes: &[u8],
    header: &wire::Header,
    view: &mut AdapterView,
    debug: bool,
) -> bool {
    if view.is_pass_through() {
        return true;
    }
    let member = header.member.as_deref().unwrap_or("");
    let path = header.path.as_deref().unwrap_or("");
    if !view.is_path_visible(path) {
        if debug {
            eprintln!("[proxy] DROP signal {member} on {path} (hidden path)");
        }
        return false;
    }
    if header.interface.as_deref() != Some(OBJECT_MANAGER)
        || !matches!(member, "InterfacesAdded" | "InterfacesRemoved")
    {
        return true;
    }
    let Ok(announced) = peek_object_path_arg(msg_bytes, header) else {
        return true;
    };

    let forward = if !view::is_adapter_path(&announced) {
        view.is_path_visible(&announced)
    } else if member == "InterfacesAdded" {
        match parse_interfaces_added(msg_bytes) {
            Ok(ifaces) => match adapter1_address(&ifaces) {
                Some(address) => {
                    let ours = view.adapter_added(&announced, address.as_deref());
                    if debug {
                        let verdict = if ours { "visible" } else { "hidden" };
                        eprintln!("[proxy] adapter {announced} added, Address {address:?}: {verdict}");
                    }
                    ours
                }
                // Further interfaces on an existing adapter.
                None => view.is_path_visible(&announced),
            },
            Err(e) => {
                if debug {
                    eprintln!("[proxy] InterfacesAdded body unparseable ({e}); judging by path");
                }
                view.is_path_visible(&announced)
            }
        }
    } else {
        let visible = view.is_path_visible(&announced);
        match parse_interfaces_removed(msg_bytes) {
            Ok(ifaces) if ifaces.iter().any(|i| i == ADAPTER1) => {
                view.adapter_removed(&announced);
                if debug {
                    eprintln!("[proxy] adapter {announced} removed (was visible: {visible})");
                }
            }
            // Some interfaces dropped; the adapter is still there.
            Ok(_) => {}
            Err(e) => {
                if debug {
                    eprintln!("[proxy] InterfacesRemoved body unparseable ({e})");
                }
            }
        }
        visible
    };
    if !forward && debug {
        eprintln!("[proxy] DROP signal {member} announcing {announced}");
    }
    forward
}

/// Parse a complete message (already framed and header-parsed by
/// [`wire`]) with zbus, for typed access to its body.
fn zbus_message(msg_bytes: &[u8]) -> anyhow::Result<zbus::message::Message> {
    use zbus::zvariant::serialized::{Context, Data};
    use zbus::zvariant::Endian as ZEndian;

    let endian = match msg_bytes.first() {
        Some(b'l') => ZEndian::Little,
        Some(b'B') => ZEndian::Big,
        b => anyhow::bail!("invalid endian byte {b:?}"),
    };
    let data: Data<'_, '_> = Data::new(msg_bytes.to_vec(), Context::new_dbus(endian, 0));
    // SAFETY: the bytes are one whole message our wire layer has
    // already framed and header-parsed; zbus validates the rest.
    Ok(unsafe { zbus::message::Message::from_bytes(data) }?)
}

fn parse_interfaces_added(msg_bytes: &[u8]) -> anyhow::Result<InterfacesAndProperties> {
    let msg = zbus_message(msg_bytes)?;
    let (_, ifaces): (zbus::zvariant::OwnedObjectPath, InterfacesAndProperties) =
        msg.body().deserialize()?;
    Ok(ifaces)
}

fn parse_interfaces_removed(msg_bytes: &[u8]) -> anyhow::Result<Vec<String>> {
    let msg = zbus_message(msg_bytes)?;
    let (_, ifaces): (zbus::zvariant::OwnedObjectPath, Vec<String>) = msg.body().deserialize()?;
    Ok(ifaces)
}

/// `None` if `ifaces` doesn't include `org.bluez.Adapter1`;
/// otherwise that interface's `Address` property, if present.
fn adapter1_address(ifaces: &InterfacesAndProperties) -> Option<Option<String>> {
    let props = ifaces.get(ADAPTER1)?;
    Some(props.get("Address").and_then(|v| match &**v {
        zbus::zvariant::Value::Str(s) => Some(s.as_str().to_owned()),
        _ => None,
    }))
}

/// The adapters (`/org/bluez/hciN` objects with `org.bluez.Adapter1`)
/// in a `GetManagedObjects` reply, each with its `Address`.
fn gmo_adapter_addresses(msg_bytes: &[u8]) -> anyhow::Result<Vec<(String, Option<String>)>> {
    let msg = zbus_message(msg_bytes)?;
    let objects: std::collections::HashMap<zbus::zvariant::OwnedObjectPath, InterfacesAndProperties> =
        msg.body().deserialize()?;
    Ok(objects
        .into_iter()
        .filter(|(path, _)| view::is_adapter_path(path.as_str()))
        .filter_map(|(path, ifaces)| adapter1_address(&ifaces).map(|a| (path.to_string(), a)))
        .collect())
}

/// Rewrite the body of a `GetManagedObjects` reply to drop entries
/// whose object-path key is in an adapter subtree hidden from this
/// connection.
///
/// Each adapter in the reply is first judged by its own `Address`
/// ([`AdapterView::adapter_listed`]), so the reply agrees with the
/// signals that follow it even while the shared allow-list lags.
///
/// Surgical wire-level splice: walk the outer `a{oa{sa{sv}}}` array,
/// find each top-level dict entry's byte range, copy through the
/// kept entries verbatim, drop the rest, patch the outer array
/// length and the message body_length. Output is byte-identical to
/// the upstream's original except for the deleted entries — no
/// re-marshaling of nested values, no HashMap-induced reordering,
/// no signature drift. (The earlier deserialise/filter/re-serialise
/// implementation occasionally produced wire bytes bluetoothctl
/// segfaulted on, despite zvariant + zbus accepting them as valid.)
fn rewrite_gmo_reply(
    msg_bytes: &[u8],
    view: &mut AdapterView,
    debug: bool,
) -> anyhow::Result<Vec<u8>> {
    if view.is_pass_through() {
        return Ok(msg_bytes.to_vec());
    }
    let endian = match msg_bytes[0] {
        b'l' => zbus::zvariant::Endian::Little,
        b'B' => zbus::zvariant::Endian::Big,
        b => anyhow::bail!("invalid endian byte 0x{b:02x}"),
    };

    let body_start = align8(wire::FIXED_HEADER_LEN + read_u32_at(msg_bytes, 12, endian) as usize);
    let body = &msg_bytes[body_start..];

    let entries = parse_outer_dict_entries(body, endian)
        .map_err(|e| anyhow::anyhow!("parse GMO outer dict: {e}"))?;
    if entries.is_empty() {
        // No entries means nothing to filter; pass through.
        return Ok(msg_bytes.to_vec());
    }

    if entries.iter().any(|(_, _, _, path)| view::is_adapter_path(path)) {
        match gmo_adapter_addresses(msg_bytes) {
            Ok(adapters) => {
                for (path, address) in adapters {
                    let ours = view.adapter_listed(&path, address.as_deref());
                    if debug {
                        let verdict = if ours { "visible" } else { "hidden" };
                        eprintln!("[proxy] GMO lists adapter {path}, Address {address:?}: {verdict}");
                    }
                }
            }
            Err(e) => {
                if debug {
                    eprintln!("[proxy] GMO body unparseable ({e}); judging adapters by path");
                }
            }
        }
    }

    // Find the original array's offsets within `body`.
    // body[0..4] = uint32 outer-array length. The dict entries
    // start at the next 8-aligned offset.
    let array_data_start = align8(4);
    let mut new_body = Vec::with_capacity(body.len());
    new_body.extend_from_slice(&body[..array_data_start]);

    // `entry_end` for non-last upstream entries includes the
    // 8-align pad bytes between this entry and the next, which
    // dbus's ARRAY length counts as inter-element padding. For the
    // upstream-last entry, `entry_end == array_data_end` (no
    // trailing pad). When filtering drops the upstream-last entry
    // and a previously-non-last entry becomes the new last, its
    // trailing pad must NOT count toward `new_array_len` — dbus
    // ARRAY length excludes padding *after* the last element.
    // Track each kept entry's content end (`inner_end`) so the
    // splice can drop the new-last entry's trailing pad.
    let mut last_inner_end_in_new: Option<usize> = None;
    for (entry_start, entry_end, inner_end, path) in &entries {
        if !view.is_path_visible(path) {
            continue;
        }
        let pre_len = new_body.len();
        new_body.extend_from_slice(&body[*entry_start..*entry_end]);
        // `inner_end <= entry_end`; offset by the same amount they
        // were apart in the source body.
        last_inner_end_in_new = Some(pre_len + (inner_end - entry_start));
    }
    if let Some(end) = last_inner_end_in_new {
        new_body.truncate(end);
    }
    let new_array_len = new_body.len() - array_data_start;

    // Patch the outer array length (the uint32 at body[0..4]).
    let arr_len_bytes = (new_array_len as u32).to_ne_bytes_endian(endian);
    new_body[0..4].copy_from_slice(&arr_len_bytes);

    // Build the full message: original header+fields, then new body.
    let mut out = Vec::with_capacity(body_start + new_body.len());
    out.extend_from_slice(&msg_bytes[..body_start]);
    out.extend_from_slice(&new_body);

    // Patch body_length in the fixed header (uint32 at offset 4).
    let body_len_bytes = (new_body.len() as u32).to_ne_bytes_endian(endian);
    out[4..8].copy_from_slice(&body_len_bytes);

    Ok(out)
}

/// Walk the outer dict of a GetManagedObjects body and return one
/// `(entry_start, entry_end, inner_end, path)` tuple per top-level
/// entry. All offsets are **byte offsets within the body**.
/// * `entry_start..entry_end` is the entry's full byte range
///   including any trailing alignment padding (i.e. through to the
///   next entry's 8-aligned start, or the array's end for the last
///   entry). Copying these ranges contiguously preserves inter-
///   entry struct alignment.
/// * `inner_end` is where the entry's actual content ends, i.e.
///   the end of the inner `a{sa{sv}}` array's payload, before any
///   trailing alignment pad. For the upstream-last entry,
///   `inner_end == entry_end`. For non-last entries `inner_end`
///   may be < `entry_end` by 1..7 bytes of dict-entry padding.
///   Splicers need this to know how much of the new last kept
///   entry to keep (the trailing pad must be trimmed because dbus
///   ARRAY length does not count pad after the last element).
fn parse_outer_dict_entries(
    body: &[u8],
    endian: zbus::zvariant::Endian,
) -> Result<Vec<(usize, usize, usize, String)>, &'static str> {
    if body.len() < 4 {
        return Err("body shorter than outer-array length field");
    }
    let array_len = read_u32_at(body, 0, endian) as usize;
    // After the uint32 length (4 bytes), pad to the alignment of
    // the array element type. DICT_ENTRY is struct-aligned (8).
    // Body itself starts at a message-offset that's already 8-
    // aligned, so position-in-body and position-in-message agree
    // on alignment.
    let array_data_start = align8(4);
    let array_data_end = array_data_start
        .checked_add(array_len)
        .ok_or("array length overflow")?;
    if body.len() < array_data_end {
        return Err("outer array length extends past body");
    }

    let mut entries = Vec::new();
    let mut cursor = array_data_start;
    while cursor < array_data_end {
        cursor = align8(cursor);
        if cursor >= array_data_end {
            break;
        }
        let entry_start = cursor;

        // Object path: uint32 length + utf8 + NUL terminator.
        if cursor + 4 > array_data_end {
            return Err("path length truncated");
        }
        let path_len = read_u32_at(body, cursor, endian) as usize;
        cursor += 4;
        let path_end = cursor
            .checked_add(path_len)
            .ok_or("path length overflow")?;
        if path_end > array_data_end {
            return Err("path content truncated");
        }
        let path = std::str::from_utf8(&body[cursor..path_end])
            .map_err(|_| "non-utf8 object path")?
            .to_owned();
        cursor = path_end + 1; // skip NUL terminator

        // Inner array `a{sa{sv}}`: align uint32-length to 4, then
        // align array contents to 8 (DICT_ENTRY alignment), then
        // skip `inner_len` content bytes.
        cursor = align4(cursor);
        if cursor + 4 > array_data_end {
            return Err("inner array length truncated");
        }
        let inner_len = read_u32_at(body, cursor, endian) as usize;
        cursor += 4;
        cursor = align8(cursor);
        let inner_end = cursor
            .checked_add(inner_len)
            .ok_or("inner array length overflow")?;
        if inner_end > array_data_end {
            return Err("inner array content truncated");
        }
        cursor = inner_end;

        // The entry ends at the next 8-aligned offset (where the
        // following dict entry would start), or at array_data_end
        // for the last entry. Including trailing padding in the
        // copied range is what preserves struct alignment when
        // splicing entries.
        let inner_end_offset = cursor;
        let entry_end = if cursor >= array_data_end {
            array_data_end
        } else {
            align8(cursor).min(array_data_end)
        };
        entries.push((entry_start, entry_end, inner_end_offset, path));
        cursor = entry_end;
    }
    Ok(entries)
}

trait U32EndianBytes {
    fn to_ne_bytes_endian(self, endian: zbus::zvariant::Endian) -> [u8; 4];
}
impl U32EndianBytes for u32 {
    fn to_ne_bytes_endian(self, endian: zbus::zvariant::Endian) -> [u8; 4] {
        match endian {
            zbus::zvariant::Endian::Little => self.to_le_bytes(),
            zbus::zvariant::Endian::Big => self.to_be_bytes(),
        }
    }
}

fn align4(n: usize) -> usize {
    (n + 3) & !3
}

/// Rewrite the body of an Introspect response so bluez child paths
/// hidden from this connection are absent from the returned XML.
/// Same surgical-replacement strategy as `rewrite_gmo_reply`: parse
/// via zbus for the typed body view, filter, re-marshal at the
/// original body offset, splice in, patch body_length.
fn rewrite_introspect_reply(
    msg_bytes: &[u8],
    object_path: &str,
    view: &AdapterView,
) -> anyhow::Result<Vec<u8>> {
    use zbus::zvariant::serialized::Context;
    use zbus::zvariant::{to_bytes, Endian as ZEndian};

    let msg = zbus_message(msg_bytes)?;
    let endian = match msg_bytes[0] {
        b'l' => ZEndian::Little,
        _ => ZEndian::Big,
    };

    let xml: String = msg.body().deserialize()?;
    let filtered_xml = introspect::filter_xml(&xml, object_path, |p| view.is_path_visible(p))?;

    let body_start = align8(wire::FIXED_HEADER_LEN + read_u32_at(msg_bytes, 12, endian) as usize);
    let body_ctx = Context::new_dbus(endian, body_start);
    let new_body_data = to_bytes(body_ctx, &filtered_xml)?;
    let new_body: &[u8] = &new_body_data;

    let mut out = Vec::with_capacity(body_start + new_body.len());
    out.extend_from_slice(&msg_bytes[..body_start]);
    out.extend_from_slice(new_body);

    let new_len = new_body.len() as u32;
    let bytes = match endian {
        ZEndian::Little => new_len.to_le_bytes(),
        ZEndian::Big => new_len.to_be_bytes(),
    };
    out[4..8].copy_from_slice(&bytes);
    Ok(out)
}

fn align8(n: usize) -> usize {
    (n + 7) & !7
}

fn read_u32_at(bytes: &[u8], off: usize, endian: zbus::zvariant::Endian) -> u32 {
    let arr = [bytes[off], bytes[off + 1], bytes[off + 2], bytes[off + 3]];
    match endian {
        zbus::zvariant::Endian::Little => u32::from_le_bytes(arr),
        zbus::zvariant::Endian::Big => u32::from_be_bytes(arr),
    }
}

/// Decode the leading object-path argument of a signal message
/// body. Used for `InterfacesAdded`/`InterfacesRemoved` whose
/// signatures (`oa{sa{sv}}` / `oas`) both begin with an object path.
fn peek_object_path_arg(call_bytes: &[u8], header: &wire::Header) -> anyhow::Result<String> {
    let body_start = wire::FIXED_HEADER_LEN
        + header.fields_array_length as usize
        + padding_to_8(wire::FIXED_HEADER_LEN + header.fields_array_length as usize);
    if call_bytes.len() < body_start + 4 {
        anyhow::bail!("body too short for object path length");
    }
    let read_u32 = |off: usize| -> u32 {
        let arr = [
            call_bytes[off],
            call_bytes[off + 1],
            call_bytes[off + 2],
            call_bytes[off + 3],
        ];
        match header.endian {
            wire::Endian::Little => u32::from_le_bytes(arr),
            wire::Endian::Big => u32::from_be_bytes(arr),
        }
    };
    let n = read_u32(body_start) as usize;
    let path_start = body_start + 4;
    let path_end = path_start + n;
    if call_bytes.len() < path_end {
        anyhow::bail!("body truncated mid-object-path");
    }
    Ok(std::str::from_utf8(&call_bytes[path_start..path_end])?.to_owned())
}

fn padding_to_8(n: usize) -> usize {
    let r = n % 8;
    if r == 0 {
        0
    } else {
        8 - r
    }
}

/// Build an `org.freedesktop.DBus.Error.AccessDenied` reply to the
/// given method-call message. zbus's high-level builder needs a
/// parsed `Message` of the original call to wire reply-serial /
/// destination correctly, so we round-trip the raw bytes through
/// `Message::from_bytes` first.
fn build_access_denied_error(call_bytes: &[u8]) -> std::io::Result<Vec<u8>> {
    use zbus::message::Message;
    use zbus::zvariant::serialized::{Context, Data};
    use zbus::zvariant::Endian as ZEndian;

    let endian = match call_bytes[0] {
        b'l' => ZEndian::Little,
        b'B' => ZEndian::Big,
        b => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("invalid endian byte 0x{b:02x}"),
            ));
        }
    };
    let ctx = Context::new_dbus(endian, 0);
    let data: Data<'_, '_> = Data::new(call_bytes.to_vec(), ctx);
    // SAFETY: we just parsed `call_bytes` ourselves and verified
    // it's a well-formed D-Bus method call before reaching here.
    let call: Message = unsafe { Message::from_bytes(data) }
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, format!("parse: {e}")))?;

    let body = "request blocked by dbus_bluez_filter_proxy: bluez object path is outside the configured allow-list".to_string();
    let reply = Message::method_error(&call, "org.freedesktop.DBus.Error.AccessDenied")
        .and_then(|b| b.build(&body))
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, format!("error msg build: {e}")))?;
    Ok(reply.data().to_vec())
}

/// Connect to the upstream socket and send the leading `\0` byte
/// with `SCM_CREDENTIALS` ancillary data carrying the proxy's own
/// uid/gid/pid. dbus-daemon binds those creds to the connection and
/// uses them as the kernel-attested identity for the SASL EXTERNAL
/// exchange that follows. Synchronous because the standard
/// `sendmsg(2)` API is sync-only and mixing raw `sendmsg` with the
/// tokio reactor is brittle; we run on a blocking thread instead.
fn sync_connect_upstream_with_creds(
    path: &std::path::Path,
) -> Result<std::os::unix::net::UnixStream> {
    use nix::sys::socket::{sendmsg, ControlMessage, MsgFlags, UnixCredentials};
    use std::io::IoSlice;
    use std::os::fd::{AsRawFd, BorrowedFd};

    let stream = std::os::unix::net::UnixStream::connect(path)
        .with_context(|| format!("connect upstream {}", path.display()))?;

    let creds = UnixCredentials::new();
    let nul = [0u8; 1];
    let iov = [IoSlice::new(&nul)];
    let cmsg = [ControlMessage::ScmCredentials(&creds)];
    // SAFETY: stream's fd outlives this BorrowedFd.
    let fd = unsafe { BorrowedFd::borrow_raw(stream.as_raw_fd()) };
    sendmsg::<()>(fd.as_raw_fd(), &iov, &cmsg, MsgFlags::empty(), None)
        .context("sendmsg with SCM_CREDENTIALS")?;

    Ok(stream)
}

/// Bidirectional byte-shuttle covering the SASL phase. The upstream
/// daemon's responses (`OK <guid>`, `AGREE_UNIX_FD`/`ERROR`, etc.)
/// pass back to the client verbatim — strict clients like dbus-fast
/// see exactly what they would from a direct connection.
///
/// The client→upstream direction is line-oriented so we can detect
/// `BEGIN\r\n` and split SASL bytes from any post-`BEGIN` carryover
/// that arrived in the same syscall (sd-bus pipelines `BEGIN` plus
/// the first message). Bytes after `BEGIN\r\n` are returned to the
/// caller, which feeds them to the message-aware relay.
///
/// The first byte from the client must be `\0` (D-Bus protocol
/// requires it). We consume and discard it: the proxy already sent
/// its own NUL+SCM_CREDENTIALS upstream, which is what binds the
/// upstream-side SASL identity. Forwarding the client's NUL would
/// have it parsed as either an extra leading-NUL (some daemons
/// reject) or, after the SASL phase, as a stray byte ahead of the
/// first message frame.
///
/// Client lines are forwarded verbatim except for the EXTERNAL
/// identity, which [`rewrite_external_identity`] replaces with the
/// proxy's own uid: the proxy has already authorised the client via
/// `SO_PEERCRED` on its own socket, and upstream will compare
/// whatever identity it receives against the proxy's `SO_PEERCRED`.
/// Without the rewrite, `--peer-uid` set to anything other than the
/// proxy's own uid fails with `REJECTED EXTERNAL`.
///
/// After `BEGIN\r\n` is forwarded the function does not return
/// immediately: it tracks how many response-expecting commands were
/// sent c→u (every command except `BEGIN`) and waits until upstream
/// has produced one `\r\n`-terminated reply for each. Without that
/// drain, a pipelined client (`\0AUTH…\r\nNEGOTIATE_UNIX_FD\r\nBEGIN\r\n`
/// in one syscall) would race upstream's SASL replies into the
/// message-aware relay, which would then misparse them as D-Bus
/// message frames.
async fn forward_sasl(
    client: &mut UnixStream,
    upstream: &mut UnixStream,
) -> Result<Vec<u8>> {
    use tokio::io::AsyncReadExt;
    let debug = std::env::var("DBUS_FILTER_PROXY_DEBUG").is_ok();

    // Consume — and drop — the client's mandatory leading NUL.
    let mut nul = [0u8; 1];
    client
        .read_exact(&mut nul)
        .await
        .context("read client leading NUL")?;
    if nul[0] != 0 {
        anyhow::bail!(
            "expected leading NUL byte from client, got 0x{:02x}",
            nul[0]
        );
    }

    // Identity to present upstream in the EXTERNAL exchange. Hex of
    // the decimal uid, as every D-Bus client encodes it.
    let own_uid_hex = hex::encode(nix::unistd::geteuid().as_raw().to_string());
    let mut awaiting_external_data = false;

    let mut c2u_pending: Vec<u8> = Vec::with_capacity(256);
    let mut u2c_pending: Vec<u8> = Vec::with_capacity(256);
    let mut carryover: Vec<u8> = Vec::new();
    // Each c→u line except BEGIN expects exactly one upstream reply
    // line per the SASL spec. Track the imbalance so we know when
    // the SASL phase is fully drained and the message-aware relay
    // can take over without misparsing a stray reply.
    let mut pending_replies: usize = 0;
    let mut begin_sent = false;
    // Separate buffers per direction: `tokio::select!` polls both
    // futures and the borrow checker treats them as live concurrently
    // even though only one wins. One buffer per arm sidesteps that.
    let mut c2u_tmp = [0u8; 1024];
    let mut u2c_tmp = [0u8; 1024];

    loop {
        if begin_sent && pending_replies == 0 {
            return Ok(carryover);
        }
        tokio::select! {
            // Stop reading from the client once BEGIN has been
            // forwarded — anything that arrives after is a message
            // frame for the post-SASL relay to consume.
            r = client.read(&mut c2u_tmp), if !begin_sent => {
                let n = r.context("read from client during SASL")?;
                if n == 0 {
                    anyhow::bail!("client EOF during SASL");
                }
                if debug {
                    eprintln!("[proxy] c->u SASL rx {n} bytes: {:?}", String::from_utf8_lossy(&c2u_tmp[..n]));
                }
                c2u_pending.extend_from_slice(&c2u_tmp[..n]);
                // Pop complete `\r\n`-terminated lines and forward
                // each one verbatim. `BEGIN` flips `begin_sent`; any
                // bytes still buffered after it are carryover.
                while let Some(crlf) = c2u_pending.windows(2).position(|w| w == b"\r\n") {
                    let line_end = crlf + 2;
                    let is_begin = c2u_pending[..crlf] == *b"BEGIN";
                    let out = rewrite_external_identity(
                        &c2u_pending[..line_end],
                        &mut awaiting_external_data,
                        &own_uid_hex,
                    );
                    upstream
                        .write_all(&out)
                        .await
                        .context("forward SASL line to upstream")?;
                    c2u_pending.drain(..line_end);
                    if is_begin {
                        begin_sent = true;
                        carryover = std::mem::take(&mut c2u_pending);
                        break;
                    }
                    pending_replies += 1;
                }
            }
            r = upstream.read(&mut u2c_tmp) => {
                let n = r.context("read from upstream during SASL")?;
                if n == 0 {
                    anyhow::bail!("upstream EOF during SASL");
                }
                if debug {
                    eprintln!("[proxy] u->c SASL rx {n} bytes: {:?}", String::from_utf8_lossy(&u2c_tmp[..n]));
                }
                // Forward verbatim, but also count complete reply
                // lines so we know when upstream has answered every
                // outstanding command.
                client
                    .write_all(&u2c_tmp[..n])
                    .await
                    .context("forward SASL reply to client")?;
                u2c_pending.extend_from_slice(&u2c_tmp[..n]);
                while let Some(crlf) = u2c_pending.windows(2).position(|w| w == b"\r\n") {
                    u2c_pending.drain(..crlf + 2);
                    pending_replies = pending_replies.saturating_sub(1);
                }
            }
        }
    }
}

/// Rewrite the identity a client claims in SASL EXTERNAL to the
/// proxy's own uid.
///
/// dbus-daemon validates the identity in `AUTH EXTERNAL <hex-uid>`
/// (or, if the client sent none and was prompted with `DATA`, the
/// follow-up `DATA <hex-uid>`) against the connecting socket's
/// `SO_PEERCRED` — which on the upstream connection is the *proxy's*
/// uid, not the client's. Every mainstream client (libdbus, sd-bus,
/// GDBus, zbus, dbus-fast) sends its own uid there, so forwarding it
/// verbatim fails with `REJECTED EXTERNAL` whenever `--peer-uid`
/// differs from the uid the proxy runs as.
///
/// `line` is one complete `\r\n`-terminated client line. `awaiting_data`
/// carries state across lines: set after an `AUTH EXTERNAL` with no
/// initial response, cleared by the next client command. Returns the
/// bytes to forward upstream.
fn rewrite_external_identity(line: &[u8], awaiting_data: &mut bool, own_uid_hex: &str) -> Vec<u8> {
    fn split_first_space(b: &[u8]) -> (&[u8], Option<&[u8]>) {
        match b.iter().position(|&c| c == b' ') {
            Some(i) => (&b[..i], Some(&b[i + 1..])),
            None => (b, None),
        }
    }
    let with_identity = |prefix: &[u8]| -> Vec<u8> {
        let mut out = Vec::with_capacity(prefix.len() + 1 + own_uid_hex.len() + 2);
        out.extend_from_slice(prefix);
        out.push(b' ');
        out.extend_from_slice(own_uid_hex.as_bytes());
        out.extend_from_slice(b"\r\n");
        out
    };

    let body = line.strip_suffix(b"\r\n").unwrap_or(line);
    let (cmd, rest) = split_first_space(body);
    match cmd {
        b"AUTH" => {
            let (mech, initial) = rest.map(split_first_space).unwrap_or((b"", None));
            if mech != b"EXTERNAL" {
                *awaiting_data = false;
                return line.to_vec();
            }
            match initial {
                Some(data) if !data.is_empty() => {
                    *awaiting_data = false;
                    with_identity(b"AUTH EXTERNAL")
                }
                _ => {
                    // No initial response: upstream will answer
                    // `DATA` and the client's next line carries the
                    // identity.
                    *awaiting_data = true;
                    line.to_vec()
                }
            }
        }
        b"DATA" if *awaiting_data => {
            *awaiting_data = false;
            with_identity(b"DATA")
        }
        _ => {
            *awaiting_data = false;
            line.to_vec()
        }
    }
}

/// Look up the connecting peer's uid via `SO_PEERCRED`. The
/// kernel-attested uid is the proxy's only independent authorization
/// signal (the SASL handshake itself is forwarded transparently to
/// upstream), so the value returned here is compared against
/// [`ProxyConfig::peer_uid`] up front in [`handle_client`].
pub fn peer_uid(stream: &UnixStream) -> Result<u32> {
    use nix::sys::socket::{getsockopt, sockopt::PeerCredentials};
    use std::os::fd::{AsRawFd, BorrowedFd};
    // SAFETY: `stream`'s fd outlives the BorrowedFd.
    let fd = unsafe { BorrowedFd::borrow_raw(stream.as_raw_fd()) };
    let cred = getsockopt(&fd, PeerCredentials).context("SO_PEERCRED")?;
    Ok(cred.uid())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::filter::FilterConfig;
    use zbus::zvariant::Endian as ZEndian;

    fn view_allowing(paths: &[&str]) -> AdapterView {
        AdapterView::new(
            &[],
            Arc::new(FilterConfig::bluez_allow(paths.iter().map(|s| s.to_string()).collect())),
        )
    }

    /// Build the bytes of one outer dict entry:
    /// `{o = path, a{sa{sv}} = [{ "I" = a{sv} { "X" = byte(value) } }]}`.
    /// `with_trailing_pad` controls whether the entry's bytes include
    /// the 6 trailing pad bytes that 8-align the next entry — present
    /// for non-last entries in the upstream body, absent for the
    /// upstream-last entry.
    ///
    /// The fixture deliberately uses a 15-byte path and a single
    /// byte-typed property so the entry's `inner_end` lands at a
    /// non-8-aligned offset (50 bytes past the entry start), which
    /// is what makes the trailing-pad bug observable.
    fn build_entry(path: &str, value: u8, with_trailing_pad: bool) -> Vec<u8> {
        assert_eq!(
            path.len(),
            15,
            "test fixture hard-codes path length 15 for predictable alignment"
        );
        let mut e = Vec::with_capacity(56);
        // Object path: u32 length, content, NUL.
        e.extend_from_slice(&15u32.to_le_bytes());
        e.extend_from_slice(path.as_bytes());
        e.push(0);
        // offset 20 within entry — already 4-aligned.
        // Inner array `a{sa{sv}}`: u32 length, then 8-aligned content.
        e.extend_from_slice(&26u32.to_le_bytes()); // inner array byte length
                                                   // offset 24 — already 8-aligned.
                                                   // One `{sa{sv}}`: iface name, then a{sv}.
        e.extend_from_slice(&1u32.to_le_bytes()); // iface name length
        e.push(b'I');
        e.push(0); // NUL
                   // offset 30 — pad to 4 for next u32.
        e.extend_from_slice(&[0, 0]);
        e.extend_from_slice(&10u32.to_le_bytes()); // props_len
                                                   // offset 36 — pad to 8 for DICT_ENTRY of {sv}.
        e.extend_from_slice(&[0, 0, 0, 0]);
        // One `{sv}`: prop name, variant of byte.
        e.extend_from_slice(&1u32.to_le_bytes()); // prop name length
        e.push(b'X');
        e.push(0); // NUL
        e.push(1); // variant signature length
        e.push(b'y'); // signature 'y'
        e.push(0); // signature NUL
        e.push(value); // byte value
                       // Entry content ends here at offset 50. Total inner_array_len
                       // is 50 - 24 = 26, matching the u32 written above.
        if with_trailing_pad {
            e.extend_from_slice(&[0; 6]);
        }
        e
    }

    /// Wrap a sequence of entry-bytes into a valid
    /// `a{oa{sa{sv}}}` GMO method-return message. The last entry
    /// must be supplied without trailing pad — dbus ARRAY length
    /// excludes pad after the last element.
    fn build_gmo_message(entries: &[Vec<u8>]) -> Vec<u8> {
        let array_len: usize = entries.iter().map(|e| e.len()).sum();
        let mut body = Vec::with_capacity(8 + array_len);
        body.extend_from_slice(&(array_len as u32).to_le_bytes());
        body.extend_from_slice(&[0; 4]); // pad to 8 (DICT_ENTRY align)
        for e in entries {
            body.extend_from_slice(e);
        }
        let mut msg = Vec::with_capacity(16 + body.len());
        msg.extend_from_slice(&[b'l', 2 /* METHOD_RETURN */, 0, 1]);
        msg.extend_from_slice(&(body.len() as u32).to_le_bytes());
        msg.extend_from_slice(&1u32.to_le_bytes()); // serial
        msg.extend_from_slice(&0u32.to_le_bytes()); // fields_array_length
        msg.extend_from_slice(&body);
        msg
    }

    /// Regression test for the trailing-pad bug: when the filter
    /// drops the upstream-last entry and a previously-non-last
    /// entry becomes the new last, the rewriter must NOT include
    /// that entry's inter-element pad bytes in the new ARRAY
    /// length. The dbus spec excludes padding *after* the last
    /// element from `ARRAY` length, and strict parsers (sd-bus,
    /// dbus-fast, jeepney) reject bodies that include it — they
    /// loop one extra time and read past the body.
    #[test]
    fn rewrite_gmo_trims_trailing_pad_when_last_entry_dropped() {
        // Three bluez paths sorted as hci0 < hci1 < hci2 by
        // BTreeMap. The filter allows only `hci1`, dropping the
        // first and last upstream entries. `hci1`'s entry happens
        // to end at a non-8-aligned inner-array offset (its single
        // byte-typed property leaves inner_end at +50 from the
        // entry's 8-aligned start), so the rewriter has 6 bytes
        // of trailing pad to potentially leak into array_len.
        let upstream = build_gmo_message(&[
            build_entry("/org/bluez/hci0", 0x10, true),
            build_entry("/org/bluez/hci1", 0x11, true),
            build_entry("/org/bluez/hci2", 0x12, false), // upstream last: no trailing pad
        ]);
        let mut view = view_allowing(&["/org/bluez/hci1"]);
        let out = rewrite_gmo_reply(&upstream, &mut view, false).expect("rewrite");

        let body_start = align8(wire::FIXED_HEADER_LEN);
        let new_body = &out[body_start..];
        let endian = ZEndian::Little;
        let array_len = read_u32_at(new_body, 0, endian) as usize;
        let array_data_start = align8(4);
        let array_data_end = array_data_start + array_len;

        let kept = parse_outer_dict_entries(new_body, endian).expect("parse outer");
        assert_eq!(
            kept.len(),
            1,
            "filter should leave exactly one entry, got {kept:?}"
        );
        let (_es, _ee, inner_end, path) = &kept[0];
        assert_eq!(path, "/org/bluez/hci1");

        // The core spec invariant: the array's content boundary
        // must land exactly at the new last entry's content end.
        // Pre-fix, this fails by 1..7 bytes (the trailing pad).
        assert_eq!(
            array_data_end, *inner_end,
            "new ARRAY length must NOT include trailing pad after the new last entry \
             (array_data_end={array_data_end}, last entry inner_end={inner_end})"
        );

        // body_length in the fixed header must agree.
        let body_len = read_u32_at(&out, 4, endian) as usize;
        assert_eq!(
            body_len,
            new_body.len(),
            "body_length header field must match actual body length"
        );
        assert_eq!(
            body_len, array_data_end,
            "body_length must equal array_data_end for an `a{{oa{{sa{{sv}}}}}}` body \
             (no trailing pad in the body either)"
        );
    }

    /// Sanity check the other direction: when the kept-last entry
    /// IS the upstream-last entry, the rewriter's output is
    /// already correct — no trailing pad to trim — and the result
    /// is still well-formed. Guards against the fix accidentally
    /// over-trimming.
    #[test]
    fn rewrite_gmo_keeps_correct_length_when_last_entry_kept() {
        let upstream = build_gmo_message(&[
            build_entry("/org/bluez/hci0", 0x10, true),
            build_entry("/org/bluez/hci1", 0x11, false), // upstream last: no trailing pad
        ]);
        let mut view = view_allowing(&["/org/bluez/hci1"]);
        let out = rewrite_gmo_reply(&upstream, &mut view, false).expect("rewrite");
        let body_start = align8(wire::FIXED_HEADER_LEN);
        let new_body = &out[body_start..];
        let endian = ZEndian::Little;
        let array_len = read_u32_at(new_body, 0, endian) as usize;
        let array_data_end = align8(4) + array_len;

        let kept = parse_outer_dict_entries(new_body, endian).expect("parse outer");
        assert_eq!(kept.len(), 1);
        let (_es, _ee, inner_end, path) = &kept[0];
        assert_eq!(path, "/org/bluez/hci1");
        assert_eq!(array_data_end, *inner_end);
    }

    // ─── SASL EXTERNAL identity rewrite ─────────────────────────────

    const OWN: &str = "31303030"; // hex("1000")

    fn rewrite(line: &str, awaiting: &mut bool) -> String {
        String::from_utf8(rewrite_external_identity(line.as_bytes(), awaiting, OWN)).unwrap()
    }

    #[test]
    fn auth_external_initial_response_is_replaced() {
        let mut awaiting = false;
        // hex("0") — a root client behind a proxy running as 1000.
        assert_eq!(rewrite("AUTH EXTERNAL 30\r\n", &mut awaiting), "AUTH EXTERNAL 31303030\r\n");
        assert!(!awaiting);
    }

    #[test]
    fn auth_external_without_initial_response_rewrites_following_data() {
        let mut awaiting = false;
        assert_eq!(rewrite("AUTH EXTERNAL\r\n", &mut awaiting), "AUTH EXTERNAL\r\n");
        assert!(awaiting, "should expect the identity on the next DATA line");
        assert_eq!(rewrite("DATA 30\r\n", &mut awaiting), "DATA 31303030\r\n");
        assert!(!awaiting);
        // A later DATA (not part of an EXTERNAL exchange) is untouched.
        assert_eq!(rewrite("DATA 30\r\n", &mut awaiting), "DATA 30\r\n");
    }

    #[test]
    fn other_mechanisms_and_commands_pass_verbatim() {
        let mut awaiting = false;
        for line in [
            "AUTH DBUS_COOKIE_SHA1 30\r\n",
            "AUTH\r\n",
            "NEGOTIATE_UNIX_FD\r\n",
            "CANCEL\r\n",
            "BEGIN\r\n",
        ] {
            assert_eq!(rewrite(line, &mut awaiting), line);
            assert!(!awaiting);
        }
        // An AUTH for a different mechanism cancels a pending EXTERNAL
        // DATA expectation.
        rewrite("AUTH EXTERNAL\r\n", &mut awaiting);
        assert!(awaiting);
        rewrite("AUTH ANONYMOUS\r\n", &mut awaiting);
        assert!(!awaiting);
        assert_eq!(rewrite("DATA 30\r\n", &mut awaiting), "DATA 30\r\n");
    }
}
