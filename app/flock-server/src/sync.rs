//! Multi-primary runtime assembly (feature `multi-primary`; docs/design.md
//! §2.2/§3.11/§6.2 M5 batch).
//!
//! The single-server form is [`crate::server::run`]; this module wires the
//! §3.10 [`flock_sync::SyncNode`] into **real process/container deployments**:
//!
//! 1. **Enrollment bundle**: `state_dir/bundle.bin` (the `enroll`
//!    subcommand's product; missing ⇒ wait —— in container orchestration,
//!    init-cluster → distribute → enroll completes before startup, and the
//!    wait semantics let `compose up` start everything at once without
//!    crash-looping);
//! 2. **TCP fabric**: [`flock_sync::TcpFabric`] bound to `sync.raft_bind`
//!    (the §6.2 srvmesh inline network), the peer table from
//!    `sync.raft_peers`;
//! 3. **Assembly**: `SyncNodeBuilder` (voters = all nodes of the root-signed
//!    directory) → `ServerCore::open_sync` (waits for Bootstrap+SetOprf to
//!    apply on this node —— submitted operations-side by
//!    `cluster-bootstrap`; the 600s wait window covers the layout order);
//! 4. **The server's own peer surface**: open the tun (`cfg.vip`) →
//!    `set_local_peer` (packets with dst = own VIP injected into the
//!    kernel) + the kernel return-path read pump (`route_outbound` back
//!    into the mesh, the §2.2 decision order);
//! 5. Listener/admin is isomorphic to the single-server
//!    [`crate::server::run`] (Direct default / Frp managed).

use std::sync::Arc;

use flock_protocol::session::ServerIdentity;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::task::JoinHandle;

use crate::config::{ListenerMode, ServerConfig};
use crate::server::{run_with_shutdown, ServerCore};

/// Bundle wait window (layout order: init-cluster → enroll may be tens of
/// seconds after up).
const BUNDLE_WAIT: std::time::Duration = std::time::Duration::from_secs(600);
/// Bootstrap/SetOprf wait window (15s retries inside open_sync cover the
/// operations-side cluster-bootstrap).
const CLUSTER_READY_WAIT: std::time::Duration = std::time::Duration::from_secs(600);
/// Poll tick between startup-wait probes (the production cadence; the
/// `*_with` variants inject shorter ticks for tests instead of sleeping
/// 2s real time, §7-M9 review F3).
const STARTUP_TICK: std::time::Duration = std::time::Duration::from_secs(2);
/// The raft form's honest startup upper bound (review F3): bundle wait +
/// cluster readiness. Exported for the SCM state machine (binary-crate
/// `service.rs`) so its StartPending wait hint covers the real wait window
/// instead of the former blanket 30s.
pub const STARTUP_WAIT_UPPER_BOUND: std::time::Duration =
    std::time::Duration::from_secs(BUNDLE_WAIT.as_secs() + CLUSTER_READY_WAIT.as_secs());

/// Start the server in raft form (`server.toml [sync] mode = "raft"`; the
/// §3.11 M5 batch hookup). The returned shape is isomorphic to
/// [`crate::server::run`] plus the Raft-graceful-shutdown handle (4th
/// element, §7-M9): after the listen task ends, the caller must await it so
/// `SyncNode::shutdown` completes before the runtime drops.
pub async fn run_raft(
    cfg: ServerConfig,
    mode: ListenerMode,
    stop: &crate::shutdown::ShutdownGuard,
) -> Result<
    (
        crate::server::RunningListener,
        JoinHandle<std::io::Result<()>>,
        JoinHandle<()>,
        JoinHandle<()>,
    ),
    String,
> {
    let sync = cfg
        .sync
        .as_ref()
        .filter(|s| s.mode == "raft")
        .ok_or("run_raft requires [sync] mode = \"raft\"")?;
    let bundle_path = sync
        .bundle
        .clone()
        .unwrap_or_else(|| cfg.state_dir.join("bundle.bin"));

    // 1. Wait for the enrollment bundle (the enroll product). Shutdown-aware
    //    (review F3): the SCM Stop token aborts the wait with a distinct
    //    error instead of running out a 600s window the SCM was told would
    //    only take 30s.
    let bytes = wait_bundle(&bundle_path, stop).await?;

    // 2. TCP fabric (direct srvmesh interconnect; peer table =
    //    sync.raft_peers).
    let mut peers = std::collections::BTreeMap::new();
    for entry in &sync.raft_peers {
        let (id, addr) = flock_sync::tcp::parse_peer_entry(entry)?;
        peers.insert(id, addr);
    }
    let fabric = flock_sync::TcpFabric::bind(sync.raft_bind, peers)
        .await
        .map_err(|e| format!("raft fabric bind {}: {e}", sync.raft_bind))?;
    eprintln!(
        "flock-server: raft fabric listening on {}",
        fabric
            .local_addr()
            .map(|a| a.to_string())
            .unwrap_or_default()
    );

    // 3. Assemble the SyncNode (voters = the whole root-signed directory;
    //    concurrent initialize from multiple nodes with the same config is
    //    safe).
    let bundle = verify_bundle(&bytes)?;
    let ident = Arc::new(bundle.identity()?);
    let directory = bundle.directory()?;
    let voters: Vec<u64> = directory
        .servers
        .iter()
        .map(|e| flock_sync::node::node_id_of(&e.server_id))
        .collect();
    let node = Arc::new(
        flock_sync::SyncNodeBuilder::new(
            flock_sync::SyncSettings::default(),
            ident.clone(),
            directory,
            fabric,
            cfg.state_dir.join("sync.redb"),
        )
        .voters(&voters)
        .build()
        .await
        .map_err(|e| format!("sync node: {e}"))?,
    );

    // Graceful shutdown (A7/A5's docker stop = SIGTERM; §7-M9: the same
    // token also carries the Windows SCM Stop): Raft shutdown first (stop
    // replication, drain in-flight writes) then exit —— redb commits are
    // already transactionally durable; this further narrows the in-flight
    // write window. Signals are wired to the token by the process entry
    // (main.rs); this task consumes it. The log line stays byte-identical to
    // the pre-§7-M9 wording (it names the outcome, whatever the trigger
    // source). The handle is returned so the caller joins it after the
    // listen task ends (no process::exit —— the SCM Stopped state machine
    // must still run).
    let raft_shutdown = {
        let n = node.clone();
        let stop = stop.clone();
        tokio::spawn(async move {
            stop.wait().await;
            eprintln!("flock-server: signal exit - Raft graceful shutdown");
            let _ = n.shutdown().await;
        })
    };

    // 4. Cluster bootstrap endpoint (bound **before** the ready wait, the
    //    §4-1 layout order): the submission channel for root-signed
    //    Bootstrap/SetOprf —— the admin endpoint (9444) starts with
    //    ServerCore only after Bootstrap applies, yet the submission itself
    //    must be able to arrive first (the chicken-and-egg solution: a
    //    dedicated channel straight to node.write). Port = admin + 1.
    let boot_bind = bootstrap_bind_of(cfg.admin_bind);
    serve_bootstrap_ep(node.clone(), boot_bind)
        .await
        .map_err(|e| format!("bootstrap endpoint bind {boot_bind}: {e}"))?;
    eprintln!("flock-server: cluster bootstrap endpoint on {boot_bind} (root-signed submissions straight to Raft)");

    // 5. ServerCore (waits for Bootstrap+SetOprf to apply; the operations-side
    //    cluster-bootstrap may come before or after). Shutdown-aware
    //    (review F3): the token aborts the readiness wait.
    let core = wait_cluster_ready(cfg.clone(), ident, node.clone(), stop).await?;

    // 6. The server's own peer surface: tun + local delivery/return path
    //    (§2.2).
    wire_local_peer(&core, &node).await;

    // 7. Listener + admin (isomorphic to the single-server run, §7-M9
    //    shutdown-aware). The router is pre-set ⇒ run() does not open a
    //    same-named tun a second time.
    core.set_router(crate::dataplane::PeerRouter::none());
    let (running, task, admin) = run_with_shutdown(core, mode, stop).await?;
    Ok((running, task, admin, raft_shutdown))
}

/// Admin port + 1 (the default slot of the dedicated cluster-bootstrap
/// channel; 9444 → 9445).
fn bootstrap_bind_of(admin: std::net::SocketAddr) -> std::net::SocketAddr {
    let mut a = admin;
    a.set_port(admin.port() + 1);
    a
}

/// Cluster bootstrap endpoint: accepts only
/// [`crate::admin::AdminRequest::SignedWrite`] (Bootstrap/SetOprf/
/// RecordInvite —— signature verification inside the state machine) and
/// `Stats`, going straight to `SyncNode::write`. Lives for the process
/// lifetime (coexisting with admin; the CLI `cluster-bootstrap`/
/// `cluster-invite` fall back to it while admin is not up).
async fn serve_bootstrap_ep(
    node: Arc<flock_sync::SyncNode>,
    bind: std::net::SocketAddr,
) -> std::io::Result<tokio::task::JoinHandle<()>> {
    let listener = tokio::net::TcpListener::bind(bind).await?;
    Ok(tokio::spawn(async move {
        loop {
            let Ok((mut io, _)) = listener.accept().await else {
                return;
            };
            let node = node.clone();
            tokio::spawn(async move {
                let _ = handle_bootstrap_conn(&node, &mut io).await;
            });
        }
    }))
}

async fn handle_bootstrap_conn(
    node: &Arc<flock_sync::SyncNode>,
    io: &mut tokio::net::TcpStream,
) -> std::io::Result<()> {
    // Same framing protocol as admin.rs ([u32 LE len][postcard
    // AdminRequest]).
    let mut hdr = [0u8; 4];
    io.read_exact(&mut hdr).await?;
    let len = u32::from_le_bytes(hdr) as usize;
    if len == 0 || len > 256 * 1024 {
        return Err(std::io::Error::other("bootstrap frame length"));
    }
    let mut buf = vec![0u8; len];
    io.read_exact(&mut buf).await?;
    let req: crate::admin::AdminRequest =
        postcard::from_bytes(&buf).map_err(|e| std::io::Error::other(e.to_string()))?;
    let resp = match req {
        crate::admin::AdminRequest::SignedWrite { req } => match node.write(req).await {
            Ok(r) => crate::admin::AdminResponse::WriteReceipt {
                text: format!("{r:?}"),
            },
            Err(e) => crate::admin::AdminResponse::Err { msg: e.to_string() },
        },
        crate::admin::AdminRequest::Stats => {
            // Pre-ready surface: leader/epoch (local view) —— for layout
            // liveness probing.
            let mut lines = Vec::new();
            lines.push(format!("node_id={}", node.id()));
            let leader = node
                .current_leader()
                .await
                .map(|l| l.to_string())
                .unwrap_or_default();
            lines.push(format!("leader={leader}"));
            lines.push(format!("epoch={}", node.local_epoch()));
            crate::admin::AdminResponse::StatsText { lines }
        }
        other => crate::admin::AdminResponse::Err {
            msg: format!("bootstrap endpoint does not accept this request ({other:?} surface)"),
        },
    };
    let out = postcard::to_allocvec(&resp).map_err(|e| std::io::Error::other(e.to_string()))?;
    io.write_all(&(out.len() as u32).to_le_bytes()).await?;
    io.write_all(&out).await?;
    io.flush().await
}

/// Wait for the bundle file to appear (enroll may precede or follow
/// startup). Shutdown-aware (§7-M9 review F3): the stop token aborts the
/// wait with the distinct "shutdown requested while waiting ..." error so
/// SCM Stop during startup ends promptly (the caller maps it to a graceful
/// exit when the token has fired).
async fn wait_bundle(
    path: &std::path::Path,
    stop: &crate::shutdown::ShutdownGuard,
) -> Result<Vec<u8>, String> {
    wait_bundle_with(path, BUNDLE_WAIT, STARTUP_TICK, stop).await
}

/// [`wait_bundle`] with injectable durations (tests use short total/tick
/// constants instead of the 600s/2s production windows).
async fn wait_bundle_with(
    path: &std::path::Path,
    total: std::time::Duration,
    tick: std::time::Duration,
    stop: &crate::shutdown::ShutdownGuard,
) -> Result<Vec<u8>, String> {
    let deadline = std::time::Instant::now() + total;
    loop {
        match std::fs::read(path) {
            Ok(b) => return Ok(b),
            Err(_) if std::time::Instant::now() < deadline => {
                eprintln!(
                    "flock-server: waiting for enrollment bundle {} (continues automatically after enroll; {:?} left)",
                    path.display(),
                    deadline.saturating_duration_since(std::time::Instant::now())
                );
                if !tick_or_stop(tick, stop).await {
                    return Err(format!(
                        "shutdown requested while waiting for enrollment bundle {}",
                        path.display()
                    ));
                }
            }
            Err(e) => return Err(format!("read {}: {e}", path.display())),
        }
    }
}

/// ServerCore (waits for cluster readiness: Bootstrap + this server's OPRF
/// wrap applied on this node). Shutdown-aware (§7-M9 review F3), same
/// contract as [`wait_bundle`].
///
/// Only transient errors are retried (prefixed by
/// [`crate::server::SYNC_NOT_READY_PREFIX`] —— the wrap has not replicated
/// yet); permanent errors (review item 2: a wrap unsealing failure = this
/// node's hybrid private key does not match the wrap, retrying is pointless)
/// propagate immediately.
async fn wait_cluster_ready(
    cfg: ServerConfig,
    ident: Arc<ServerIdentity>,
    node: Arc<flock_sync::SyncNode>,
    stop: &crate::shutdown::ShutdownGuard,
) -> Result<Arc<ServerCore>, String> {
    wait_cluster_ready_with(cfg, ident, node, CLUSTER_READY_WAIT, STARTUP_TICK, stop).await
}

/// [`wait_cluster_ready`] with injectable durations (tests).
async fn wait_cluster_ready_with(
    cfg: ServerConfig,
    ident: Arc<ServerIdentity>,
    node: Arc<flock_sync::SyncNode>,
    total: std::time::Duration,
    tick: std::time::Duration,
    stop: &crate::shutdown::ShutdownGuard,
) -> Result<Arc<ServerCore>, String> {
    let deadline = std::time::Instant::now() + total;
    loop {
        match ServerCore::open_sync(cfg.clone(), ident.clone(), node.clone()).await {
            Ok(core) => return Ok(core),
            Err(e)
                if e.starts_with(crate::server::SYNC_NOT_READY_PREFIX)
                    && std::time::Instant::now() < deadline =>
            {
                // The tick names the real interval (2s in production; short
                // under the paused-clock tests).
                eprintln!("flock-server: {e} - retrying in {}s", tick.as_secs());
                if !tick_or_stop(tick, stop).await {
                    return Err(
                        "shutdown requested while waiting for cluster readiness (Bootstrap/local OPRF wrap not applied yet)"
                            .into(),
                    );
                }
            }
            Err(e) if e.starts_with(crate::server::SYNC_NOT_READY_PREFIX) => {
                return Err(format!(
                    "cluster not ready within 600s (Bootstrap/local OPRF wrap not applied): {e}"
                ))
            }
            Err(e) => return Err(e), // permanent error (unsealing failure etc.) - propagate now
        }
    }
}

/// One shutdown-aware wait tick (§7-M9 review F3): the stop token races the
/// sleep, so a shutdown request ends the wait within the tick instead of
/// after it. `false` ⇒ the token fired (the caller returns the distinct
/// shutdown error); `true` ⇒ a normal tick elapsed, keep polling.
async fn tick_or_stop(tick: std::time::Duration, stop: &crate::shutdown::ShutdownGuard) -> bool {
    tokio::select! {
        _ = stop.wait() => false,
        _ = tokio::time::sleep(tick) => true,
    }
}

/// The server's own peer surface (§2.2):
/// - `set_local_peer`: inbound packets with dst = own VIP → the tun write
///   pump (A2 ping / A4 iperf);
/// - return-path read pump: tun output (ICMP returns / local stack traffic)
///   → `SyncNode::route_outbound`.
///
/// No tun (a deployment without NET_ADMIN) ⇒ log and skip (control-flow
/// only; the device↔device forwarding surface is unaffected).
pub async fn wire_local_peer(core: &Arc<ServerCore>, node: &Arc<flock_sync::SyncNode>) {
    let vip = core.cfg.vip;
    match crate::dataplane::PeerRouter::open_tun_session(&core.cfg.tun_name, vip).await {
        Some((tun, sess)) => {
            let kernel_tx = sess.tx.clone();
            node.set_local_peer(vip, Arc::new(KernelSink(kernel_tx)));
            let node = node.clone();
            tokio::spawn(async move {
                let mut sess = sess;
                while let Some(pkt) = sess.rx.recv().await {
                    node.route_outbound(&pkt).await;
                }
            });
            // The device handle is kept alive (the interface lives with the
            // handle).
            std::mem::forget(tun);
            eprintln!(
                "flock-server: local peer wired vip={vip} (dst=local VIP into kernel + return path into mesh)"
            );
        }
        None => {
            eprintln!("flock-server: no tun - local VIP delivery degraded (cross-server forwarding unaffected)")
        }
    }
}

/// The tun write-pump sink (the ForwardPlane local-delivery seam).
struct KernelSink(tokio::sync::mpsc::Sender<Vec<u8>>);

impl flock_sync::PacketSink for KernelSink {
    fn deliver(&self, pkt: &[u8]) -> std::io::Result<()> {
        self.0.try_send(pkt.to_vec()).map_err(|e| {
            std::io::Error::new(
                std::io::ErrorKind::WouldBlock,
                format!("kernel write pump full: {e}"),
            )
        })
    }
}

fn verify_bundle(bytes: &[u8]) -> Result<crate::bundle::NodeBundle, String> {
    let b = crate::bundle::NodeBundle::from_bytes(bytes).ok_or("bundle file failed to decode")?;
    b.verify().map(|_| b)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    /// §7-M9 review F3: the shared wait tick races the stop token against
    /// the sleep —— the trigger ends the wait mid-tick, not after it (the
    /// SCM Stop-during-startup path). Paused clock, trigger task on the same
    /// virtual timeline: two full 2s ticks, then the 4.5s trigger aborts the
    /// third — no real sleeps.
    #[tokio::test(start_paused = true)]
    async fn tick_or_stop_resolves_promptly_on_trigger() {
        let stop = crate::shutdown::Shutdown::new();
        let g = stop.handle();
        // Trigger at virtual T=4.5s (the paused runtime auto-advances while
        // the loop below awaits its ticks).
        let trigger = tokio::spawn({
            let stop = stop.clone();
            async move {
                tokio::time::sleep(Duration::from_millis(4500)).await;
                stop.trigger();
            }
        });
        let mut ticks = 0u32;
        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                if !tick_or_stop(Duration::from_secs(2), &g).await {
                    return;
                }
                ticks += 1;
            }
        })
        .await
        .expect("the tick loop resolves promptly on the trigger");
        assert_eq!(
            ticks, 2,
            "two normal ticks, then the trigger aborts the third"
        );
        trigger.await.expect("trigger task joins");
    }

    /// §7-M9 review F3: the bundle wait returns the distinct
    /// "shutdown requested while waiting ..." error when the token fires
    /// (injectable durations: the 600s window cut to a few paused ticks;
    /// the trigger lands at virtual T=5s).
    #[tokio::test(start_paused = true)]
    async fn wait_bundle_aborts_on_shutdown() {
        let stop = crate::shutdown::Shutdown::new();
        let g = stop.handle();
        let dir = tempfile::tempdir().expect("tmp");
        let path = dir.path().join("bundle.bin");
        let trigger = tokio::spawn({
            let stop = stop.clone();
            async move {
                tokio::time::sleep(Duration::from_secs(5)).await;
                stop.trigger();
            }
        });
        let res = tokio::time::timeout(
            Duration::from_secs(30),
            wait_bundle_with(&path, Duration::from_secs(600), Duration::from_secs(2), &g),
        )
        .await
        .expect("no 600s wait once the token fires")
        .expect_err("a missing bundle waits; after the trigger it aborts");
        assert!(
            res.contains("shutdown requested while waiting for enrollment bundle"),
            "distinct shutdown error: {res}"
        );
        trigger.await.expect("trigger task joins");
    }

    /// §7-M9 review F3 (the working half): the bundle wait completes as
    /// soon as the file appears — the shutdown-awareness never blocks the
    /// happy path. The file lands at virtual T=35ms (three 10ms ticks).
    #[tokio::test(start_paused = true)]
    async fn wait_bundle_returns_when_file_appears() {
        let stop = crate::shutdown::Shutdown::new();
        let g = stop.handle();
        let dir = tempfile::tempdir().expect("tmp");
        let path = dir.path().join("bundle.bin");
        let writer = tokio::spawn({
            let p = path.clone();
            async move {
                tokio::time::sleep(Duration::from_millis(35)).await;
                std::fs::write(&p, b"bundle-bytes").expect("write bundle");
            }
        });
        let bytes = tokio::time::timeout(
            Duration::from_secs(30),
            wait_bundle_with(
                &path,
                Duration::from_secs(600),
                Duration::from_millis(10),
                &g,
            ),
        )
        .await
        .expect("resolves without running out the window")
        .expect("bundle read");
        assert_eq!(bytes, b"bundle-bytes");
        writer.await.expect("writer task joins");
    }

    /// §7-M9 review F3: the exported upper bound is the sum of the two wait
    /// windows (the SCM StartPending hint is sized from it in service.rs).
    #[test]
    fn startup_wait_upper_bound_covers_both_windows() {
        assert_eq!(STARTUP_WAIT_UPPER_BOUND, Duration::from_secs(1200));
    }
}
