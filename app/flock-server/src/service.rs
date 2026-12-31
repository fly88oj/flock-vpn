//! flock-server Windows service form (docs/design.md §7-M9; the server-side
//! counterpart of the client's `app/flock-client/src/service.rs`).
//!
//! `flock-server service`: started by the SCM ⇒ the dispatcher + state
//! machine below (StartPending → Running → Stopped, SCM Stop = graceful
//! shutdown with a wait hint); started anywhere else (terminal/container
//! debugging) ⇒ falls back to the foreground run (the same-meaning path as
//! the Unix `run`).
//!
//! **Server-local copy, not a parameterized client-side reuse** (§7-M9
//! decision): the client's dispatcher closure (`run_service_inner`) and its
//! install helpers are entangled with the client config/IPC surface
//! (ControlPaths, supervise, tray Run key); parameterizing them would
//! reshape tested client code for zero behavior gain. Both sides instead
//! follow the same documented pattern (SCM state machine + wait hints +
//! event-log source + failure-recovery policy), with this comment as the
//! cross-reference. The client's tests stay green untouched.
//!
//! Service logs (§7-M9): under the SCM stderr is discarded, so the state
//! machine redirects stdout+stderr to `<state_dir>/flock-server.log`
//! (append; `SetStdHandle` **before** the runtime starts —— `winhost.rs`)
//! and keeps Event Log entries for start/stop/fatal errors. A startup
//! failure therefore lands in the Event Log **with the error text**, so
//! `sc query` showing "stopped" is diagnosable.

use std::ffi::OsString;
use std::path::PathBuf;
use std::time::Duration;

use crate::winhost::{self, EventLevel};
use flock_server::config::ServerConfig;
use flock_server::shutdown::Shutdown;

/// Service name (SCM identity; the same string the installer registers and
/// the event-log source uses).
pub const SERVICE_NAME: &str = "flock-server";

/// Stop state-machine wait_hint (the longest graceful-shutdown duration the
/// SCM expects: accept-loop drain + tun teardown + Raft replication stop are
/// all sub-second; the hint is generous by design).
const STOP_HINT: Duration = Duration::from_secs(30);

/// The SCM status handle, reachable from the control handler (§7-M9 review
/// F2): filled right after `register()` returns so the Stop arm can report
/// STOP_PENDING **before** triggering the graceful shutdown (the handler
/// closure cannot capture the handle —— it does not exist yet at
/// registration time). The type is `Send + Sync` (windows-service 0.8.1
/// marks it so: the underlying SERVICE_STATUS_HANDLE is thread-safe).
static STATUS: std::sync::OnceLock<windows_service::service_control_handler::ServiceStatusHandle> =
    std::sync::OnceLock::new();

/// The StartPending wait hint for the assembly phase (§7-M9 review F3):
/// the single-server form assembles in seconds and keeps the 30s hint; the
/// raft form may legally spend up to `sync::STARTUP_WAIT_UPPER_BOUND`
/// (bundle wait + cluster readiness), so its hint is that bound + 60s
/// slack —— SCM Stop during that window still ends promptly (the waits are
/// shutdown-aware and the post-token error maps to a graceful exit).
fn start_pending_hint(cfg: &ServerConfig) -> Duration {
    let raft = cfg.sync.as_ref().is_some_and(|s| s.mode == "raft");
    if raft {
        startup_wait_upper_bound() + Duration::from_secs(60)
    } else {
        Duration::from_secs(30)
    }
}

/// The raft startup bound from the lib (feature-gated: the `sync` module
/// only exists in multi-primary builds; the fallback equals the bound value
/// and is unreachable for a raft config in a non-multi-primary build ——
/// `run_server` rejects raft configs there before any wait).
#[cfg(feature = "multi-primary")]
fn startup_wait_upper_bound() -> Duration {
    flock_server::sync::STARTUP_WAIT_UPPER_BOUND
}

#[cfg(not(feature = "multi-primary"))]
fn startup_wait_upper_bound() -> Duration {
    Duration::from_secs(600)
}

/// Dispatch failure code for a non-SCM start
/// (StartServiceCtrlDispatcherW: process not started by the SCM).
const ERROR_FAILED_SERVICE_CONTROLLER_CONNECT: i32 = 1063;

/// Non-zero exit code for failure paths (the SCM/recovery policy recognizes
/// failure exits by it; graceful shutdown = 0).
const SVC_EXIT_FAILURE: u32 = 1;

/// The service log file path (documented in docs/manual/service-install.md;
/// under the SCM this file carries everything stderr would have shown).
pub fn service_log_path(cfg: &ServerConfig) -> PathBuf {
    cfg.state_dir.join("flock-server.log")
}

/// `service` subcommand entry (Windows).
pub fn cmd_service(cfg_path: PathBuf) -> Result<(), String> {
    service_entry(cfg_path)
}

/// SCM context (the dispatcher's extern callback cannot take closures ⇒
/// passed through a OnceLock).
struct ServiceCtx {
    cfg_path: PathBuf,
    stop: Shutdown,
}
static SERVICE_CTX: std::sync::OnceLock<ServiceCtx> = std::sync::OnceLock::new();

windows_service::define_windows_service!(ffi_service_main, windows_service_main);

/// Dispatch: SCM context ⇒ the state machine below; a direct terminal run
/// falls back to the foreground server (the client's debug-form precedent).
pub fn service_entry(cfg_path: PathBuf) -> Result<(), String> {
    let ctx = ServiceCtx {
        cfg_path,
        stop: Shutdown::new(),
    };
    if SERVICE_CTX.set(ctx).is_err() {
        return Err("service context initialized twice".into());
    }
    match windows_service::service_dispatcher::start(SERVICE_NAME, ffi_service_main) {
        Ok(()) => Ok(()),
        // Non-SCM context (terminal/container debugging): run the foreground
        // server (same assembly, signals wired instead of the SCM handler).
        Err(windows_service::Error::Winapi(e))
            if e.raw_os_error() == Some(ERROR_FAILED_SERVICE_CONTROLLER_CONNECT) =>
        {
            eprintln!(
                "flock-server: non-SCM context, running the server in the foreground (debug form)"
            );
            let rt = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .map_err(|e| e.to_string())?;
            let Some(ctx) = SERVICE_CTX.get() else {
                return Err("service context missing".into());
            };
            let cfg = ServerConfig::load(&ctx.cfg_path)?;
            // The watcher spawns a task — the non-SCM fallback owns the
            // runtime, so it spawns with rt.spawn (valid outside block_on,
            // unlike the CLI run path which spawns inside its block_on).
            let watcher = rt.spawn(crate::signal_watch_task(ctx.stop.clone()));
            let outcome = rt.block_on(crate::run_server(cfg, ctx.stop.handle()));
            watcher.abort();
            outcome
        }
        Err(e) => Err(format!("SCM dispatch failed: {e}")),
    }
}

fn windows_service_main(_args: Vec<OsString>) {
    let Some(ctx) = SERVICE_CTX.get() else {
        winhost::log_event(
            EventLevel::Error,
            "service context missing (internal error)",
        );
        return;
    };
    // SCM handler registration comes **first** (the client's review-item 6
    // shape): only while holding the status handle can later paths such as a
    // config load failure land Stopped(+non-zero exit code) in the state
    // machine; if registration itself fails ⇒ no handle to set — the event
    // log + a non-zero process exit code are the backstop (the SCM records
    // by process exit).
    let stop = ctx.stop.clone();
    let registered = windows_service::service_control_handler::register(
        SERVICE_NAME,
        move |event| {
            match event {
            windows_service::service::ServiceControl::Stop => {
                // §7-M9 Stop contract (review F2): report STOP_PENDING
                // **first** —— controls_accepted empty (no further controls
                // during the shutdown), exit 0, STOP_HINT wait hint,
                // checkpoint bumped —— then trigger the graceful path (accept
                // loop stops, tun torn down). The SCM therefore observes a
                // well-formed stop transition instead of a Running → Stopped
                // jump; the state machine sets Stopped below once the run
                // returns (graceful ⇒ exit 0).
                winhost::log_event(EventLevel::Info, "SCM Stop -> graceful shutdown");
                if let Some(status) = STATUS.get() {
                    let _ = status.set_service_status(windows_service::service::ServiceStatus {
                        service_type: windows_service::service::ServiceType::OWN_PROCESS,
                        current_state: windows_service::service::ServiceState::StopPending,
                        controls_accepted: windows_service::service::ServiceControlAccept::empty(),
                        exit_code: windows_service::service::ServiceExitCode::Win32(0),
                        checkpoint: 1,
                        wait_hint: STOP_HINT,
                        process_id: None,
                    });
                }
                stop.trigger();
                windows_service::service_control_handler::ServiceControlHandlerResult::NoError
            }
            windows_service::service::ServiceControl::Interrogate => {
                windows_service::service_control_handler::ServiceControlHandlerResult::NoError
            }
            _ => windows_service::service_control_handler::ServiceControlHandlerResult::NotImplemented,
        }
        },
    );
    let handler = match registered {
        Ok(h) => h,
        Err(e) => {
            winhost::log_event(
                EventLevel::Error,
                &format!("SCM handler registration failed: {e}"),
            );
            std::process::exit(2);
        }
    };
    // Review F2: the handle is Copy + Send + Sync —— publish it for the
    // control handler's STOP_PENDING report (see the STATUS docs).
    let _ = STATUS.set(handler);
    let set = |state: windows_service::service::ServiceState,
               exit_code: u32,
               accept_stop: bool,
               wait_hint: Duration| {
        let _ = handler.set_service_status(windows_service::service::ServiceStatus {
            service_type: windows_service::service::ServiceType::OWN_PROCESS,
            current_state: state,
            controls_accepted: if accept_stop {
                windows_service::service::ServiceControlAccept::STOP
            } else {
                windows_service::service::ServiceControlAccept::empty()
            },
            exit_code: windows_service::service::ServiceExitCode::Win32(exit_code),
            checkpoint: 0,
            wait_hint,
            process_id: None,
        });
    };
    set(
        windows_service::service::ServiceState::StartPending,
        0,
        false,
        STOP_HINT,
    );
    // Config first (a load failure must land in the Event Log with the error
    // text —— §7-M9 "sc query showing stopped is diagnosable").
    let cfg = match ServerConfig::load(&ctx.cfg_path) {
        Ok(c) => c,
        Err(e) => {
            winhost::log_event(EventLevel::Error, &format!("config load failed: {e}"));
            set(
                windows_service::service::ServiceState::Stopped,
                SVC_EXIT_FAILURE,
                false,
                Duration::ZERO,
            );
            return;
        }
    };
    // State hardening (§7-M9, review F1): fail closed —— an ACL/owner that
    // cannot be verified refuses the start (Event Log carries the error
    // text). This runs **before** the log redirect: the redirect creates the
    // state dir (plain create_dir_all) when missing, which would defeat the
    // atomic-creation branch — hardened-then-logged keeps the no-inheritance
    // window property.
    if let Err(e) = crate::harden_state_dir(&cfg) {
        winhost::log_event(
            EventLevel::Error,
            &format!("state directory hardening failed (refusing to start): {e}"),
        );
        set(
            windows_service::service::ServiceState::Stopped,
            SVC_EXIT_FAILURE,
            false,
            Duration::ZERO,
        );
        return;
    }
    // Service logs (§7-M9): redirect stdout+stderr to the state-dir log file
    // BEFORE any further output and before the runtime starts. From here on,
    // every stderr line (runtime, data plane, assembly) lands in the file.
    let log_path = service_log_path(&cfg);
    if let Err(e) = winhost::redirect_std_streams(&log_path) {
        winhost::log_event(
            EventLevel::Error,
            &format!("service log redirect to {} failed: {e}", log_path.display()),
        );
        set(
            windows_service::service::ServiceState::Stopped,
            SVC_EXIT_FAILURE,
            false,
            Duration::ZERO,
        );
        return;
    }
    winhost::log_event(
        EventLevel::Info,
        &format!(
            "flock-server service starting (config {}; log {})",
            ctx.cfg_path.display(),
            log_path.display()
        ),
    );
    // Review F3: re-report StartPending with an **honest** hint now that the
    // config is known — the raft form may spend up to
    // `sync::STARTUP_WAIT_UPPER_BOUND` waiting for enroll + cluster
    // readiness (the waits are shutdown-aware), the single-server form
    // assembles in seconds and keeps 30s.
    set(
        windows_service::service::ServiceState::StartPending,
        0,
        false,
        start_pending_hint(&cfg),
    );
    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            winhost::log_event(EventLevel::Error, &format!("runtime creation failed: {e}"));
            set(
                windows_service::service::ServiceState::Stopped,
                SVC_EXIT_FAILURE,
                false,
                Duration::ZERO,
            );
            return;
        }
    };
    set(
        windows_service::service::ServiceState::Running,
        0,
        true,
        Duration::ZERO,
    );
    // A panic also lands Stopped(+non-zero) + the event log (the client's
    // catch_unwind shape; AssertUnwindSafe: the post-panic assembly state is
    // not reused, the process exits right away).
    let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        rt.block_on(crate::run_server(cfg, ctx.stop.handle()))
    }));
    let res = match res {
        Ok(r) => r,
        Err(panic) => {
            let msg = if let Some(s) = panic.downcast_ref::<&str>() {
                (*s).to_string()
            } else if let Some(s) = panic.downcast_ref::<String>() {
                s.clone()
            } else {
                "<non-string panic payload>".to_string()
            };
            winhost::log_event(EventLevel::Error, &format!("service panic: {msg}"));
            Err(format!("service panic: {msg}"))
        }
    };
    if let Err(e) = &res {
        winhost::log_event(
            EventLevel::Error,
            &format!("service exited abnormally: {e}"),
        );
    }
    let exit = if res.is_ok() { 0 } else { SVC_EXIT_FAILURE };
    winhost::log_event(EventLevel::Info, "flock-server service stopped");
    set(
        windows_service::service::ServiceState::Stopped,
        exit,
        false,
        Duration::ZERO,
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The documented log-file layout: `<state_dir>/flock-server.log`
    /// (§7-M9; the service-install manual and the assertion harness key off
    /// this path).
    #[test]
    fn service_log_path_is_under_the_state_dir() {
        let cfg: ServerConfig = toml::from_str(
            "state_dir = 'C:/ProgramData/FlockVPN/server/state'\n\
             advertise_endpoint = '127.0.0.1:9443'",
        )
        .unwrap();
        let p = service_log_path(&cfg);
        assert_eq!(
            p,
            PathBuf::from("C:/ProgramData/FlockVPN/server/state/flock-server.log")
        );
    }

    /// The service identity is the installer's identity (§7-M9: one string
    /// across SCM registration, the event-log source and `sc query`).
    #[test]
    fn service_name_matches_the_installer() {
        assert_eq!(SERVICE_NAME, "flock-server");
        assert_eq!(crate::install::SERVICE_NAME_FOR_INSTALL, SERVICE_NAME);
    }

    /// §7-M9 review F3: the StartPending hint is honest per form — the
    /// single-server form keeps 30s; the raft form gets
    /// `STARTUP_WAIT_UPPER_BOUND + 60s` (enroll wait + cluster readiness are
    /// legal startup work).
    #[test]
    fn start_pending_hint_is_honest_per_form() {
        let single: ServerConfig = toml::from_str(
            "state_dir = 'C:/ProgramData/FlockVPN/server/state'\n\
             advertise_endpoint = '127.0.0.1:9443'",
        )
        .unwrap();
        assert_eq!(start_pending_hint(&single), Duration::from_secs(30));
        let raft: ServerConfig = toml::from_str(
            "state_dir = 'C:/ProgramData/FlockVPN/server/state'\n\
             advertise_endpoint = '127.0.0.1:9443'\n\
             [sync]\n\
             mode = 'raft'\n\
             raft_peers = ['1=raft-1:9500']",
        )
        .unwrap();
        assert_eq!(
            start_pending_hint(&raft),
            startup_wait_upper_bound() + Duration::from_secs(60)
        );
    }
}
