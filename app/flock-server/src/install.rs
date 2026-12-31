//! flock-server service install/uninstall on Windows (docs/design.md §7-M9;
//! the server-side counterpart of the client's `app/flock-client/src/install.rs`).
//!
//! `flock-server install [--config <server.toml>]`: the SCM service
//! `flock-server` ("Flock VPN Server"), LocalSystem, OWN_PROCESS,
//! AUTO_START, the same failure-recovery policy as the client (restart on
//! the 1st/2nd failure, 5s delay, none from the 3rd on, counter reset after
//! 24h —— graceful-shutdown exit 0 does not trigger recovery) and the
//! event-log source registration (HKLM, with install). Installation writes
//! the **installation-time** absolute `--config` path into the service
//! definition (the SCM working directory = system32, so relative paths are
//! unusable —— the client precedent). Service logs live under the state dir
//! (`flock-server service` redirects there; `crate::service`).
//!
//! **Server-local copy, not a parameterized client-side reuse** —— same
//! decision as `crate::service` (the client install helpers also handle the
//! tray Run key and systemd/launchd rendering; splitting a shared core would
//! reshape tested client code for zero behavior gain). The client's tests
//! stay green untouched. Both implementations follow the identical
//! SCM/registry patterns; this comment is the cross-reference.

use std::ffi::OsString;
use std::path::{Path, PathBuf};

/// SCM service name (== `crate::service::SERVICE_NAME`; asserted in the
/// service module's tests).
pub(crate) const SERVICE_NAME_FOR_INSTALL: &str = "flock-server";
/// Display name (SCM `sc qc` / the services snap-in).
pub const SERVICE_DISPLAY_NAME: &str = "Flock VPN Server";

/// Wait budget for `stop()` to land in STOPPED (review F7b; polls every
/// 200ms — windows-service has no wait_for_state).
const STOP_WAIT_BUDGET: std::time::Duration = std::time::Duration::from_secs(30);

/// Handle access for the "existing definition" opens (reinstall and
/// uninstall). `stop()` requires STOP **on this handle** (ControlService
/// checks the handle's access, not the caller's token), the stop-wait poll
/// needs QUERY_STATUS, the removal needs DELETE (review N1: a reopen with
/// DELETE | QUERY_STATUS only left a running instance unstoppable).
fn existing_definition_access() -> windows_service::service::ServiceAccess {
    use windows_service::service::ServiceAccess;
    ServiceAccess::STOP | ServiceAccess::DELETE | ServiceAccess::QUERY_STATUS
}
/// ERROR_SERVICE_MARKED_FOR_DELETE (review F7b: a reinstall racing a still
/// stopping previous instance).
const ERROR_SERVICE_MARKED_FOR_DELETE: i32 = 1072;

/// The `open_service` error message (review F7a): `ServiceManager::
/// local_computer(CONNECT)` succeeds non-elevated, so the denial lands on
/// `open_service(STOP|DELETE)` —— the raw "Access is denied" must name the
/// elevation requirement (the docs promise it for install **and**
/// uninstall). Pure function over the error ⇒ unit-testable without the
/// SCM. `verb` = "install" / "uninstall" for the spelled-out remedy.
fn open_service_error(e: &windows_service::Error, verb: &str) -> String {
    if let windows_service::Error::Winapi(e) = e {
        if e.raw_os_error() == Some(5 /* ERROR_ACCESS_DENIED */) {
            return format!(
                "access denied: {verb}ing the service requires an administrator - re-run \
                 `flock-server {verb}` from an elevated session"
            );
        }
    }
    format!("query service: {e}")
}

/// The `create_service` error message (review F7b): 1072 means the previous
/// instance is still stopping (marked for delete until its process exits) ——
/// not an administrator problem.
fn create_service_error(e: &windows_service::Error) -> String {
    if let windows_service::Error::Winapi(e) = e {
        if e.raw_os_error() == Some(ERROR_SERVICE_MARKED_FOR_DELETE) {
            return "create service: previous instance still stopping - retry in a few seconds"
                .into();
        }
    }
    format!("create service (administrator required): {e}")
}

/// Poll until the service reports STOPPED (review F7b): `stop()` is
/// asynchronous —— deleting immediately leaves the definition
/// marked-for-delete until the process exits, and a reinstall's
/// `create_service` then fails with 1072 plus a misleading "(administrator
/// required)". Polls `query_status()` every 200ms up to `budget`
/// (windows-service has no wait_for_state).
fn wait_for_stopped(
    service: &windows_service::service::Service,
    budget: std::time::Duration,
) -> Result<(), String> {
    use windows_service::service::ServiceState;
    let deadline = std::time::Instant::now() + budget;
    loop {
        let state = service
            .query_status()
            .map_err(|e| format!("query service status: {e}"))?
            .current_state;
        match state {
            ServiceState::Stopped => return Ok(()),
            _ if std::time::Instant::now() >= deadline => {
                return Err(format!(
                    "previous instance did not reach STOPPED within {}s (still {state:?}) - \
                     it finishes stopping on its own; retry in a few seconds",
                    budget.as_secs()
                ));
            }
            _ => std::thread::sleep(std::time::Duration::from_millis(200)),
        }
    }
}

/// Install the service (idempotent reinstall: an existing definition is
/// stopped + deleted first). Administrator required (CREATE_SERVICE) —— a
/// non-elevated session gets the manager open error spelled out.
pub fn install(cfg_path: &Path) -> Result<(), String> {
    use std::time::Duration;
    use windows_service::service::{
        ServiceAction, ServiceActionType, ServiceErrorControl, ServiceFailureActions,
        ServiceFailureResetPeriod, ServiceInfo, ServiceStartType, ServiceType,
    };
    use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};

    let exe = current_exe()?;
    let cfg = abs_config(cfg_path)?;

    let manager = match ServiceManager::local_computer(
        None::<&str>,
        ServiceManagerAccess::CREATE_SERVICE | ServiceManagerAccess::CONNECT,
    ) {
        Ok(m) => m,
        Err(e) => {
            return Err(format!(
                "failed to open the service manager (service installation requires an \
                 administrator: re-run `flock-server install` from an elevated session): {e}"
            ))
        }
    };
    // Idempotent reinstall: delete first when it exists — skipped when absent.
    // Review F7a: a non-elevated session gets the denial spelled out here.
    match manager.open_service(SERVICE_NAME_FOR_INSTALL, existing_definition_access()) {
        Ok(existing) => {
            // `stop()` needs SERVICE_STOP on this very handle (ControlService
            // checks the handle's access, not the caller's token): without it
            // a running instance is silently not stopped (review N1).
            let _ = existing.stop(); // ignore not-running errors
                                     // Review F7b: `stop()` is asynchronous —— wait for STOPPED
                                     // before the delete, or the definition lingers marked-for-delete
                                     // and the create below fails with 1072.
            wait_for_stopped(&existing, STOP_WAIT_BUDGET)?;
            existing
                .delete()
                .map_err(|e| format!("delete old service definition: {e}"))?;
            println!("removed old service definition (reinstall)");
        }
        Err(windows_service::Error::Winapi(e))
            if e.raw_os_error() == Some(1060 /* ERROR_SERVICE_DOES_NOT_EXIST */) => {}
        Err(e) => return Err(open_service_error(&e, "install")),
    }

    let info = ServiceInfo {
        name: OsString::from(SERVICE_NAME_FOR_INSTALL),
        display_name: OsString::from(SERVICE_DISPLAY_NAME),
        service_type: ServiceType::OWN_PROCESS,
        start_type: ServiceStartType::AutoStart,
        error_control: ServiceErrorControl::Normal,
        executable_path: exe,
        launch_arguments: vec![
            OsString::from("service"),
            OsString::from("--config"),
            OsString::from(cfg.clone()),
        ],
        dependencies: vec![],
        account_name: None, // LocalSystem (§7-M9: the server owns the tun adapter + the state dir)
        account_password: None,
    };
    let service = manager
        .create_service(&info, windows_service::service::ServiceAccess::ALL_ACCESS)
        .map_err(|e| create_service_error(&e))?;
    // Failure-recovery policy (§7-M9, the client's §7-M6.3 policy): restart
    // on the 1st/2nd failure (5s delay), no action from the 3rd on (capped
    // at 3; graceful-shutdown exit 0 does not trigger recovery).
    service
        .update_failure_actions(ServiceFailureActions {
            reset_period: ServiceFailureResetPeriod::After(Duration::from_secs(86400)),
            reboot_msg: None,
            command: None,
            actions: Some(vec![
                ServiceAction {
                    action_type: ServiceActionType::Restart,
                    delay: Duration::from_secs(5),
                },
                ServiceAction {
                    action_type: ServiceActionType::Restart,
                    delay: Duration::from_secs(5),
                },
                ServiceAction {
                    action_type: ServiceActionType::None,
                    delay: Duration::default(),
                },
            ]),
        })
        .map_err(|e| format!("set recovery policy: {e}"))?;
    register_event_log_source()?;
    println!(
        "service installed: {} (\"{SERVICE_DISPLAY_NAME}\", AUTO_START + failure-recovery \
         restart; command line: service --config {}; service log: <the state_dir from the \
         config>/flock-server.log)",
        SERVICE_NAME_FOR_INSTALL,
        cfg.display()
    );
    Ok(())
}

/// Stop + delete the service definition (idempotent: a missing service is a
/// no-op). The event-log source is removed with it.
pub fn uninstall() -> Result<(), String> {
    use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};

    let manager = match ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
    {
        Ok(m) => m,
        Err(e) => {
            return Err(format!(
                "failed to open the service manager (service uninstallation requires an \
                 administrator: re-run `flock-server uninstall` from an elevated session): {e}"
            ))
        }
    };
    let service = match manager.open_service(SERVICE_NAME_FOR_INSTALL, existing_definition_access())
    {
        Ok(s) => s,
        Err(windows_service::Error::Winapi(e))
            if e.raw_os_error() == Some(1060 /* ERROR_SERVICE_DOES_NOT_EXIST */) =>
        {
            println!("service not installed (idempotent skip)");
            return Ok(());
        }
        // Review F7a: the non-elevated denial lands here (the manager CONNECT
        // succeeds) —— spell the elevation requirement out.
        Err(e) => return Err(open_service_error(&e, "uninstall")),
    };
    let _ = service.stop(); // stop a running instance (SCM Stop -> graceful shutdown; ignore not-running errors)
                            // Review F7b: wait for STOPPED before the delete —— otherwise the
                            // definition lingers marked-for-delete until the process exits (a
                            // reinstall in that window fails with 1072).
    wait_for_stopped(&service, STOP_WAIT_BUDGET)?;
    service
        .delete()
        .map_err(|e| format!("delete service (administrator required): {e}"))?;
    unregister_event_log_source();
    println!("service uninstalled");
    Ok(())
}

/// Event-log source registration (HKLM; ships with the service install,
/// needs an administrator): TypesSupported at full value. Without a message
/// DLL ⇒ events render as insertion strings (the client's §7-M6.3 note; a
/// message-template DLL is a later polish item).
fn register_event_log_source() -> Result<(), String> {
    use winreg::enums::HKEY_LOCAL_MACHINE;
    use winreg::RegKey;
    let base = RegKey::predef(HKEY_LOCAL_MACHINE);
    let (key, _) = base
        .create_subkey(r"SYSTEM\CurrentControlSet\Services\EventLog\Application\flock-server")
        .map_err(|e| format!("register event log source (administrator required): {e}"))?;
    key.set_value("TypesSupported", &7u32) // ERROR|WARNING|INFORMATION
        .map_err(|e| format!("write TypesSupported: {e}"))?;
    Ok(())
}

fn unregister_event_log_source() {
    use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_ALL_ACCESS};
    use winreg::RegKey;
    let _ = RegKey::predef(HKEY_LOCAL_MACHINE)
        .open_subkey_with_flags(
            r"SYSTEM\CurrentControlSet\Services\EventLog\Application",
            KEY_ALL_ACCESS,
        )
        .and_then(|k| k.delete_subkey("flock-server"));
}

/// Absolute path of the current exe (referenced by the service definition;
/// the install action and the runtime binary are one and the same).
fn current_exe() -> Result<PathBuf, String> {
    std::env::current_exe().map_err(|e| format!("locate current executable: {e}"))
}

/// Absolute config path (carried on the service command line; see the
/// "installation-time path" note in the module docs).
fn abs_config(cfg_path: &Path) -> Result<PathBuf, String> {
    if cfg_path.is_absolute() {
        return Ok(cfg_path.to_path_buf());
    }
    std::env::current_dir()
        .map(|cwd| cwd.join(cfg_path))
        .map_err(|e| format!("resolve relative config path {}: {e}", cfg_path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Display name fixed by the brief (§7-M9): "Flock VPN Server".
    #[test]
    fn display_name_is_flock_vpn_server() {
        assert_eq!(SERVICE_DISPLAY_NAME, "Flock VPN Server");
    }

    /// Relative config paths resolve against the CWD (the SCM working
    /// directory is system32, so the service command line must carry the
    /// absolute form).
    #[test]
    fn abs_config_resolves_relative_paths() {
        let p = abs_config(Path::new("server.toml")).expect("resolve");
        assert!(
            p.is_absolute(),
            "relative input resolves to absolute: {p:?}"
        );
        let direct = abs_config(Path::new("C:/etc/flock/server.toml")).expect("absolute");
        assert_eq!(direct, PathBuf::from("C:/etc/flock/server.toml"));
    }

    /// Review F7a: the non-elevated `open_service` denial (ERROR_ACCESS_DENIED
    /// = 5) is spelled out with the elevation requirement; other errors keep
    /// the plain query wording. Pure function —— no SCM touched.
    #[test]
    fn open_service_denial_names_the_elevation_requirement() {
        let denied = windows_service::Error::Winapi(std::io::Error::from_raw_os_error(5));
        for verb in ["install", "uninstall"] {
            let msg = open_service_error(&denied, verb);
            assert!(
                msg.contains("administrator"),
                "the denial names the elevation requirement: {msg}"
            );
            assert!(
                msg.contains(&format!("flock-server {verb}")),
                "the remedy names the command: {msg}"
            );
        }
        let other = windows_service::Error::Winapi(std::io::Error::from_raw_os_error(1060));
        let msg = open_service_error(&other, "uninstall");
        assert!(
            msg.starts_with("query service:"),
            "non-denial errors keep the plain wording: {msg}"
        );
    }

    /// Review N1: the "existing definition" handle carries STOP (the
    /// reinstall's `stop()` would otherwise be refused on a running instance),
    /// DELETE and QUERY_STATUS (the stop-wait poll).
    #[test]
    fn existing_definition_handle_can_stop_delete_and_query() {
        use windows_service::service::ServiceAccess;
        let access = existing_definition_access();
        for needed in [
            ServiceAccess::STOP,
            ServiceAccess::DELETE,
            ServiceAccess::QUERY_STATUS,
        ] {
            assert!(
                access.intersects(needed),
                "the existing-definition handle must carry {needed:?}"
            );
        }
    }

    /// Review F7b: a 1072 (ERROR_SERVICE_MARKED_FOR_DELETE) create failure
    /// says "previous instance still stopping" instead of the misleading
    /// "(administrator required)".
    #[test]
    fn create_service_1072_names_the_stop_race() {
        let marked = windows_service::Error::Winapi(std::io::Error::from_raw_os_error(1072));
        let msg = create_service_error(&marked);
        assert!(
            msg.contains("previous instance still stopping"),
            "1072 names the still-stopping race: {msg}"
        );
        assert!(
            !msg.contains("administrator"),
            "1072 is not an elevation problem: {msg}"
        );
        let denied = windows_service::Error::Winapi(std::io::Error::from_raw_os_error(5));
        let msg = create_service_error(&denied);
        assert!(
            msg.contains("administrator"),
            "other create errors keep the elevation wording: {msg}"
        );
    }
}
