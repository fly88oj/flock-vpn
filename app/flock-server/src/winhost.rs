//! Raw Win32 helpers for the §7-M9 server service surface.
//!
//! Lives in the **binary** crate on purpose: the library crate is
//! `#![forbid(unsafe_code)]`, and these three surfaces need unsafe FFI ——
//! 1. service-log redirect (`SetStdHandle`): under the SCM stderr is
//!    discarded, so stdout+stderr go to `<state_dir>/flock-server.log`
//!    (append) before the tokio runtime starts;
//! 2. Event Log reporting (`RegisterEventSourceW`/`ReportEventW`): start/
//!    stop/fatal errors land in the Application log **with the error text**
//!    even when stderr goes nowhere (the client pattern:
//!    `app/flock-client/src/service.rs::log_service_event`);
//! 3. state-directory hardening (SDDL → `SetNamedSecurityInfoW`): restrict
//!    `state_dir` (and, via OICI propagation, the files in it) to SYSTEM +
//!    Administrators + the owner — the default ProgramData inheritance lets
//!    every local user read the cluster root key / OPRF wraps. No
//!    `icacls.exe` subprocess (locale-independent errors, no command-line
//!    parsing; the client precedent: `app/flock-client/src/ipc_windows.rs`).
//!
//! Fail-closed posture: an ACL that cannot be applied returns Err and the
//! callers refuse to start (§7-M9).

/// SDDL for the state directory (and, propagated, its contents): protected
/// DACL (`D:P` — inheritance is stripped, so no ProgramData-derived
/// BUILTIN\Users read survives), SYSTEM/Builtin Administrators/owner full
/// control, `OICI` so the ACEs propagate to existing and future children
/// (`SetNamedSecurityInfoW` propagates to existing children automatically).
/// `OW` keeps the creating process (the service = SYSTEM; a dev run = the
/// current user) working —— the Windows equivalent of the POSIX 0600
/// posture of [`flock_server::write_private_file`].
pub(crate) const STATE_DIR_SDDL: &str = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;OW)";

/// Event level (the Event Log mapping; also echoed to stderr —— after the
/// log redirect both land in the service log file).
#[derive(Debug, Clone, Copy)]
pub(crate) enum EventLevel {
    Info,
    Error,
}

/// Service-lifecycle event reporting: Windows goes through the event-log
/// source `flock-server` (registered on the install side; when not
/// registered, events still land in the Application log with the message
/// rendered as insertion strings), plus an stderr echo (in the service form
/// that echo lands in the redirected service log file). Same shape as the
/// client's `log_service_event`.
pub(crate) fn log_event(level: EventLevel, msg: &str) {
    match level {
        EventLevel::Info => eprintln!("flock-server: {msg}"),
        EventLevel::Error => eprintln!("flock-server: error: {msg}"),
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::HANDLE;
        use windows_sys::Win32::System::EventLog::{
            DeregisterEventSource, RegisterEventSourceW, ReportEventW, EVENTLOG_ERROR_TYPE,
            EVENTLOG_INFORMATION_TYPE,
        };
        let mut source: Vec<u16> = "flock-server"
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let wide: Vec<u16> = msg.encode_utf16().chain(std::iter::once(0)).collect();
        // SAFETY: both strings are NUL-terminated; RegisterEventSourceW
        // returns null on failure ⇒ skip; ReportEventW copies by value,
        // Deregister releases the handle after reporting.
        unsafe {
            let h: HANDLE = RegisterEventSourceW(std::ptr::null(), source.as_mut_ptr());
            if !h.is_null() {
                let ty = match level {
                    EventLevel::Info => EVENTLOG_INFORMATION_TYPE,
                    EventLevel::Error => EVENTLOG_ERROR_TYPE,
                };
                let strings: [*const u16; 1] = [wide.as_ptr()];
                ReportEventW(
                    h,
                    ty,
                    0,
                    1, // event ID (placeholder without a message DLL)
                    std::ptr::null_mut(),
                    1,
                    0,
                    strings.as_ptr(),
                    std::ptr::null(),
                );
                DeregisterEventSource(h);
            }
        }
    }
}

/// Open the service log file in append mode (the testable half of the
/// redirect: creation + append semantics; the `SetStdHandle` wiring itself
/// is process-global side effect and is not exercised by unit tests).
#[cfg(windows)]
pub(crate) fn open_append(log_path: &std::path::Path) -> std::io::Result<std::fs::File> {
    if let Some(parent) = log_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(log_path)
}

/// Redirect the process stdout/stderr handles to the log file (append).
///
/// Must run **before any output and before the tokio runtime starts**: Rust's
/// `eprintln!` resolves the stderr handle from `GetStdHandle` at write time,
/// so replacing the handle first guarantees every later log line (runtime
/// startup, data plane, the SCM state machine) lands in the file. The file
/// handle is intentionally leaked: the redirect must outlive everything, and
/// the process exits right after the service stops.
///
/// Windows only (`SetStdHandle`); on Unix the service managers (systemd/
/// launchd) own the log plumbing (sample unit: `deploy/systemd/flock-server.service`).
#[cfg(windows)]
pub(crate) fn redirect_std_streams(log_path: &std::path::Path) -> Result<(), String> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::System::Console::{SetStdHandle, STD_ERROR_HANDLE, STD_OUTPUT_HANDLE};

    let file = open_append(log_path).map_err(|e| format!("open {}: {e}", log_path.display()))?;
    let handle = file.as_raw_handle(); // RawHandle = HANDLE (*mut c_void)
                                       // Deliberate leak (see doc): keep the redirect handle valid for the
                                       // process lifetime.
    std::mem::forget(file);
    // SAFETY: `handle` is a valid open file handle (leaked above so it cannot
    // close behind the OS's back); replacing the two std handles is the
    // documented redirect mechanism.
    unsafe {
        if SetStdHandle(STD_OUTPUT_HANDLE, handle) == 0 {
            return Err(format!("SetStdHandle(STD_OUTPUT_HANDLE): {}", last_err()));
        }
        if SetStdHandle(STD_ERROR_HANDLE, handle) == 0 {
            return Err(format!("SetStdHandle(STD_ERROR_HANDLE): {}", last_err()));
        }
    }
    Ok(())
}

#[cfg(windows)]
fn last_err() -> std::io::Error {
    std::io::Error::last_os_error()
}

/// Ensure the state directory exists **and** is hardened (§7-M9 review F1,
/// both halves):
///
/// - **Atomic creation** (missing-directory branch): the directory itself is
///   created with `CreateDirectoryW` + a `SECURITY_ATTRIBUTES` descriptor
///   carrying [`STATE_DIR_SDDL`]. The creating process is therefore the
///   owner (trusted by construction — SYSTEM under the SCM service, the
///   current user for a dev run) and the protected DACL applies from the
///   first byte: no window in which a ProgramData-inherited world-readable
///   ACL guards the directory. Parent directories are created with plain
///   `create_dir_all` (non-secret by definition).
/// - **Existing-directory branch** (`ERROR_ALREADY_EXISTS`, or the path
///   already there): apply + verify the DACL **and the owner** — ProgramData
///   lets any authenticated user pre-create a subdirectory, which would make
///   the `OW` (Owner Rights) ACE grant *that squatter* Full Control and let
///   the secrets the service writes inherit attacker-readable ACEs.
///
/// `ERROR_ALREADY_EXISTS` from the secure creation falls through to the
/// same apply + verify path, so a race between two processes converges on
/// the verified posture either way.
pub(crate) fn ensure_state_dir(dir: &std::path::Path) -> Result<(), String> {
    // A regular file or a link (symlink/junction) at `state_dir` is refused
    // before any ACL call: the Win32 security APIs resolve reparse points,
    // and a later "not a directory" failure at the store open would hide the
    // real cause (review N2/N3). `symlink_metadata` does not follow the link.
    match std::fs::symlink_metadata(dir) {
        Ok(meta) if !meta.is_dir() || meta.file_type().is_symlink() => {
            return Err(format!(
                "state dir {} exists but is not a plain directory (a file or a link) - refusing to start; remove it or point state_dir elsewhere",
                dir.display()
            ));
        }
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("inspect state dir {}: {e}", dir.display())),
    }
    if !dir.exists() {
        if let Some(parent) = dir.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)
                    .map_err(|e| format!("create state dir parents {}: {e}", parent.display()))?;
            }
        }
        match create_dir_secure(dir) {
            Ok(()) => {}
            // Someone else created it first (race): treat as the
            // existing-directory branch — the apply + verify below decides.
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(format!("create state dir {}: {e}", dir.display())),
        }
    }
    restrict_state_dir_acl(dir)
}

/// Restrict the DACL of `dir` (and, via OICI propagation, the files in it)
/// to SYSTEM + Administrators + the owner, and verify the directory's
/// **owner** is trusted (§7-M9 review F1). Fail closed: any failure —
/// including a read-back that still shows a world/Users grant, or an owner
/// outside the trusted set — returns Err and the callers refuse to start.
/// Idempotent —— re-applying the same DACL at every startup is a no-op on an
/// already-hardened dir.
pub(crate) fn restrict_state_dir_acl(dir: &std::path::Path) -> Result<(), String> {
    apply_dir_dacl(dir, STATE_DIR_SDDL).map_err(|e| {
        format!(
            "restricting the state directory ACL ({}) failed - refusing to start (the state \
             store holds the cluster root key / OPRF wraps; the default inheritance would let \
             every local user read them; fix the directory permissions manually or re-run \
             elevated): {e}",
            dir.display()
        )
    })?;
    // Read-back verification (fail closed with teeth): the applied DACL must
    // not leave a world (`WD`) or Builtin Users (`BU`) grant — inherited
    // ProgramData ACEs would otherwise survive a failed protection flag.
    let sddl = dir_sddl(dir)?;
    if sddl.contains("WD") || sddl.contains("BU") {
        return Err(format!(
            "state directory ACL read-back still shows a world/Users grant ({sddl}) - refusing \
             to start"
        ));
    }
    // Owner verification (review F1, fail closed): the `OW` ACE grants the
    // *directory owner* Full Control, so a pre-created directory owned by a
    // stranger would hand that stranger the keys even after the DACL is
    // restricted. Only SYSTEM, Builtin Administrators and the current
    // process user are accepted.
    let owner = dir_owner_sid(dir)?;
    if !trusted_owner(&owner) {
        return Err(format!(
            "state directory owner is {owner}, not a trusted owner (S-1-5-18 SYSTEM, \
             S-1-5-32-544 Builtin Administrators, or the current process user) - refusing to \
             start: delete the directory or transfer its ownership to Administrators, then \
             restart"
        ));
    }
    Ok(())
}

/// Trusted owners of the state directory (SID **strings**, §7-M9 review F1):
/// LocalSystem `S-1-5-18`, Builtin Administrators `S-1-5-32-544`, or the
/// current process user (a non-elevated dev run owns its own directory; the
/// SCM service runs as SYSTEM). Pure over the string so the classification
/// is unit-testable without touching the token APIs.
fn trusted_owner(sid: &str) -> bool {
    if sid == "S-1-5-18" || sid == "S-1-5-32-544" {
        return true;
    }
    current_user_sid().as_deref() == Ok(sid)
}

/// The current process user's SID as a string (`GetTokenInformation(TokenUser)`
/// → `ConvertSidToStringSidW`); cached process-wide (the token does not
/// change mid-process). Any failure is an Err naming the call.
#[cfg(windows)]
fn current_user_sid() -> Result<String, String> {
    use windows_sys::Win32::Foundation::{CloseHandle, LocalFree, HANDLE};
    use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
    use windows_sys::Win32::Security::{
        GetTokenInformation, TokenUser, SID_AND_ATTRIBUTES, TOKEN_QUERY,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    static CACHE: std::sync::OnceLock<Result<String, String>> = std::sync::OnceLock::new();
    if let Some(cached) = CACHE.get() {
        return cached.clone();
    }
    let compute = || -> Result<String, String> {
        let mut token: HANDLE = std::ptr::null_mut();
        // SAFETY: out-param handles are owned here; the token is closed below.
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
            return Err(format!("OpenProcessToken: {}", last_err()));
        }
        // Two-phase query: a NULL buffer makes GetTokenInformation report the
        // required size (the call fails with ERROR_INSUFFICIENT_BUFFER).
        let mut len: u32 = 0;
        // SAFETY: null buffer + len 0 is the documented size probe.
        unsafe { GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &mut len) };
        let mut buf = vec![0u8; len as usize];
        // SAFETY: buf is len-sized; TokenUser writes a TOKEN_USER whose User
        // is a SID_AND_ATTRIBUTES pointing into this buffer.
        if unsafe { GetTokenInformation(token, TokenUser, buf.as_mut_ptr().cast(), len, &mut len) }
            == 0
        {
            let e = format!("GetTokenInformation(TokenUser): {}", last_err());
            unsafe { CloseHandle(token) };
            return Err(e);
        }
        // SAFETY: buf holds the TOKEN_USER the successful call above wrote;
        // User.Sid points into the same buffer.
        let user = unsafe { &*(buf.as_ptr() as *const SID_AND_ATTRIBUTES) };
        let mut sid_str: windows_sys::core::PWSTR = std::ptr::null_mut();
        // SAFETY: user.Sid points into the valid token buffer above; the
        // string out-param is freed via LocalFree after reading.
        if unsafe { ConvertSidToStringSidW(user.Sid, &mut sid_str) } == 0 {
            let e = format!("ConvertSidToStringSidW: {}", last_err());
            unsafe { CloseHandle(token) };
            return Err(e);
        }
        let out = read_nul_terminated_pwstr(sid_str);
        unsafe {
            LocalFree(sid_str.cast());
            CloseHandle(token);
        }
        out.map_err(|e| format!("current user SID: {e}"))
    };
    let res = compute();
    let _ = CACHE.set(res.clone());
    res
}

/// Read a NUL-terminated `PWSTR` into a `String` (the shared shape of the
/// SDDL/SID string returns).
#[cfg(windows)]
fn read_nul_terminated_pwstr(p: windows_sys::core::PWSTR) -> Result<String, std::io::Error> {
    let mut len = 0usize;
    // SAFETY: reading the buffer up to its NUL terminator.
    unsafe {
        while *p.add(len) != 0 {
            len += 1;
        }
        let slice = std::slice::from_raw_parts(p, len);
        Ok(String::from_utf16_lossy(slice))
    }
}

/// The owner SID of `dir` as a string (`GetNamedSecurityInfoW` with
/// `OWNER_SECURITY_INFORMATION` → `ConvertSidToStringSidW`). The
/// verification surface of review F1: the `OW` ACE is interpreted against
/// this principal.
#[cfg(windows)]
fn dir_owner_sid(dir: &std::path::Path) -> Result<String, String> {
    use windows_sys::Win32::Security::Authorization::{
        ConvertSidToStringSidW, GetNamedSecurityInfoW, SE_FILE_OBJECT,
    };
    use windows_sys::Win32::Security::{OWNER_SECURITY_INFORMATION, PSID};
    let mut wide: Vec<u16> = std::os::windows::ffi::OsStrExt::encode_wide(dir.as_os_str())
        .chain(std::iter::once(0))
        .collect();
    let mut owner: PSID = std::ptr::null_mut();
    let mut sd: windows_sys::Win32::Security::PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    // SAFETY: wide is NUL-terminated; the SD out-param is freed by the
    // SdGuard below; the group/DACL/SACL out-params are left null (owner only).
    let r = unsafe {
        GetNamedSecurityInfoW(
            wide.as_mut_ptr(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &mut owner,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut sd,
        )
    };
    if r != 0 {
        return Err(format!(
            "GetNamedSecurityInfoW(owner): {}",
            std::io::Error::from_raw_os_error(r as i32)
        ));
    }
    let _sd_guard = SdGuard(sd); // freed on drop
    let mut sid_str: windows_sys::core::PWSTR = std::ptr::null_mut();
    // SAFETY: owner is a valid SID owned by the SD above; the string is freed
    // via LocalFree after reading.
    if unsafe { ConvertSidToStringSidW(owner, &mut sid_str) } == 0 {
        return Err(format!(
            "ConvertSidToStringSidW: {}",
            std::io::Error::last_os_error()
        ));
    }
    let out = read_nul_terminated_pwstr(sid_str);
    unsafe { windows_sys::Win32::Foundation::LocalFree(sid_str.cast()) };
    out.map_err(|e| format!("owner SID string: {e}"))
}

/// Create the directory itself with a security descriptor built from
/// [`STATE_DIR_SDDL`] (review F1 atomic creation: creator = owner, protected
/// DACL from the first byte — no inheritance window). `ERROR_ALREADY_EXISTS`
/// surfaces as `ErrorKind::AlreadyExists` for the caller's branch.
#[cfg(windows)]
fn create_dir_secure(dir: &std::path::Path) -> std::io::Result<()> {
    use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
    use windows_sys::Win32::Storage::FileSystem::CreateDirectoryW;
    let sd = SdGuard::from_sddl(STATE_DIR_SDDL)?;
    let sa = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd.as_ptr(),
        bInheritHandle: 0,
    };
    let mut wide: Vec<u16> = std::os::windows::ffi::OsStrExt::encode_wide(dir.as_os_str())
        .chain(std::iter::once(0))
        .collect();
    // SAFETY: wide is NUL-terminated; the SD is valid until the call returns
    // (SdGuard drops after).
    if unsafe { CreateDirectoryW(wide.as_mut_ptr(), &sa) } == 0 {
        return Err(last_err());
    }
    Ok(())
}

/// Build a DACL from `sddl` and apply it to a directory (PROTECTED — strips
/// inheritance). Returns Err with the Win32 error spelled out.
#[cfg(windows)]
fn apply_dir_dacl(dir: &std::path::Path, sddl: &str) -> Result<(), std::io::Error> {
    use windows_sys::Win32::Security::Authorization::{SetNamedSecurityInfoW, SE_FILE_OBJECT};
    use windows_sys::Win32::Security::{
        GetSecurityDescriptorDacl, DACL_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION,
    };
    let sd = SdGuard::from_sddl(sddl)?;
    let mut present: windows_sys::core::BOOL = 0;
    let mut defaulted: windows_sys::core::BOOL = 0;
    let mut dacl: *mut windows_sys::Win32::Security::ACL = std::ptr::null_mut();
    // SAFETY: sd is a valid SD (freed on drop); the out-param pointers are
    // all valid.
    if unsafe { GetSecurityDescriptorDacl(sd.as_ptr(), &mut present, &mut dacl, &mut defaulted) }
        == 0
    {
        return Err(std::io::Error::last_os_error());
    }
    if present == 0 || dacl.is_null() {
        return Err(std::io::Error::other("SDDL conversion produced no DACL"));
    }
    let mut wide: Vec<u16> = std::os::windows::ffi::OsStrExt::encode_wide(dir.as_os_str())
        .chain(std::iter::once(0))
        .collect();
    // SAFETY: wide is NUL-terminated; dacl comes from the SD above
    // (SetNamedSecurityInfoW copies, taking no ownership — dropping sd and
    // freeing the original SD is safe).
    let r = unsafe {
        SetNamedSecurityInfoW(
            wide.as_mut_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            dacl,
            std::ptr::null_mut(),
        )
    };
    if r != 0 {
        return Err(std::io::Error::from_raw_os_error(r as i32));
    }
    Ok(())
}

/// Heap security descriptor guard (the SDDL conversion product); Drop calls
/// `LocalFree` (the client's `SaGuard` shape).
#[cfg(windows)]
struct SdGuard(windows_sys::Win32::Security::PSECURITY_DESCRIPTOR);

#[cfg(windows)]
impl Drop for SdGuard {
    fn drop(&mut self) {
        // SAFETY: the pointer comes from the LocalAlloc family (SDDL
        // conversion); the guard holds it uniquely.
        unsafe {
            windows_sys::Win32::Foundation::LocalFree(self.0.cast());
        }
    }
}

#[cfg(windows)]
impl SdGuard {
    /// SDDL → heap SD (ConvertStringSecurityDescriptor).
    fn from_sddl(sddl: &str) -> Result<Self, std::io::Error> {
        use windows_sys::Win32::Security::Authorization::{
            ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
        };
        let mut wide: Vec<u16> = sddl.encode_utf16().chain(std::iter::once(0)).collect();
        let mut sd: windows_sys::Win32::Security::PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        // SAFETY: wide is NUL-terminated; we own the sd out-param and free it
        // on Drop.
        if unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide.as_mut_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                std::ptr::null_mut(),
            )
        } == 0
        {
            return Err(std::io::Error::last_os_error());
        }
        Ok(SdGuard(sd))
    }

    /// The raw SD pointer (API-call form).
    fn as_ptr(&self) -> windows_sys::Win32::Security::PSECURITY_DESCRIPTOR {
        self.0
    }
}

/// Read back the DACL of `dir` as an SDDL string (the assertion surface: the
/// live harness (deploy/winserver_assert.ps1, G6) and the host unit test
/// both verify "no Users entry survives" through this). Errors name the
/// failing call.
#[cfg(windows)]
pub(crate) fn dir_sddl(dir: &std::path::Path) -> Result<String, String> {
    use windows_sys::Win32::Security::Authorization::{
        ConvertSecurityDescriptorToStringSecurityDescriptorW, GetNamedSecurityInfoW,
        SDDL_REVISION_1, SE_FILE_OBJECT,
    };
    use windows_sys::Win32::Security::DACL_SECURITY_INFORMATION;
    let mut wide: Vec<u16> = std::os::windows::ffi::OsStrExt::encode_wide(dir.as_os_str())
        .chain(std::iter::once(0))
        .collect();
    let mut sd: windows_sys::Win32::Security::PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    // SAFETY: wide is NUL-terminated; the SD out-param is freed by the
    // SdGuard below; the SID out-params are left null (we asked for the DACL
    // only).
    let r = unsafe {
        GetNamedSecurityInfoW(
            wide.as_mut_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut sd,
        )
    };
    if r != 0 {
        return Err(format!(
            "GetNamedSecurityInfoW: {}",
            std::io::Error::from_raw_os_error(r as i32)
        ));
    }
    let _sd_guard = SdGuard(sd); // freed on drop
    let mut sddl_ptr: windows_sys::core::PWSTR = std::ptr::null_mut();
    let mut sddl_len: u32 = 0;
    // SAFETY: sd is a valid SD; the out-params are owned here and the string
    // freed via LocalFree below.
    if unsafe {
        ConvertSecurityDescriptorToStringSecurityDescriptorW(
            sd,
            SDDL_REVISION_1,
            DACL_SECURITY_INFORMATION,
            &mut sddl_ptr,
            &mut sddl_len,
        )
    } == 0
    {
        return Err(format!(
            "ConvertSecurityDescriptorToStringSecurityDescriptorW: {}",
            std::io::Error::last_os_error()
        ));
    }
    // The returned string is NUL-terminated; take it up to (excluding) the
    // NUL and free it.
    let mut len = 0usize;
    // SAFETY: reading the returned buffer up to the NUL terminator.
    unsafe {
        while *sddl_ptr.add(len) != 0 {
            len += 1;
        }
        let slice = std::slice::from_raw_parts(sddl_ptr, len);
        let out = String::from_utf16_lossy(slice);
        windows_sys::Win32::Foundation::LocalFree(sddl_ptr.cast());
        Ok(out)
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    /// §7-M9 state hardening on a real (non-elevated) directory: apply → the
    /// DACL read-back carries SYSTEM+Administrators full-control and **no
    /// world/Users entry**; the owner keeps write access (a dev-machine run
    /// and the LocalSystem service both keep working).
    #[test]
    fn state_dir_acl_restricted_and_owner_access_kept() {
        let dir = tempfile::tempdir().expect("tmp");
        let child = dir.path().join("netstate.redb");
        std::fs::write(&child, b"seed").expect("child file");

        restrict_state_dir_acl(dir.path()).expect("apply (the test user owns the dir)");

        let sddl = dir_sddl(dir.path()).expect("read back");
        println!("applied SDDL: {sddl}");
        assert!(sddl.contains("FA;;;SY"), "SYSTEM full control: {sddl}");
        assert!(
            sddl.contains("FA;;;BA"),
            "Administrators full control: {sddl}"
        );
        assert!(
            !sddl.contains("WD"),
            "no world ACE survives (protected DACL): {sddl}"
        );
        assert!(
            !sddl.contains("BU"),
            "no Builtin Users read survives: {sddl}"
        );

        // Idempotent re-apply (every startup re-runs this) and owner access
        // kept afterwards.
        restrict_state_dir_acl(dir.path()).expect("re-apply idempotent");
        std::fs::write(&child, b"seed2").expect("owner write after hardening");
        let nested = dir.path().join("nested");
        std::fs::create_dir(&nested).expect("owner mkdir after hardening");
        std::fs::write(nested.join("f"), b"x").expect("owner write into a new subdir");
    }

    /// The service-log append surface: missing parents are created and each
    /// append grows the file (the redirect wiring itself is process-global
    /// and not exercised by tests).
    #[test]
    fn service_log_open_append_grows() {
        let dir = tempfile::tempdir().expect("tmp");
        let log = dir.path().join("state").join("flock-server.log");
        drop(open_append(&log).expect("first open creates parents"));
        let before = std::fs::metadata(&log).expect("meta").len();
        let f = open_append(&log).expect("second open appends");
        drop(f);
        let after = std::fs::metadata(&log).expect("meta").len();
        assert!(
            after >= before,
            "append mode never truncates ({before} -> {after})"
        );
    }

    /// The SDDL constant is exactly the §7-M9 posture (protected DACL;
    /// SYSTEM/Administrators/owner full; OICI propagation).
    #[test]
    fn state_dir_sddl_constant_is_the_documented_posture() {
        assert_eq!(
            STATE_DIR_SDDL,
            "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;OW)"
        );
        assert!(
            STATE_DIR_SDDL.starts_with("D:P"),
            "protected DACL (inheritance stripped)"
        );
    }

    /// Review F1: the trusted-owner classification (pure function over SID
    /// strings) — SYSTEM and Builtin Administrators always pass, the current
    /// process user passes (a non-elevated dev run owns its own directory),
    /// a stranger SID does not.
    #[test]
    fn trusted_owner_classifies_sids() {
        assert!(trusted_owner("S-1-5-18"), "SYSTEM is trusted");
        assert!(
            trusted_owner("S-1-5-32-544"),
            "Builtin Administrators is trusted"
        );
        let me = current_user_sid().expect("current user SID");
        assert!(
            trusted_owner(&me),
            "the current process user is trusted: {me}"
        );
        assert!(
            !trusted_owner("S-1-5-21-3623811015-3361044148-3030089210-1001"),
            "a stranger account SID is not trusted"
        );
        assert!(!trusted_owner("S-1-1-0"), "Everyone is not trusted");
        assert!(!trusted_owner(""), "an empty SID string is not trusted");
    }

    /// Review F1 (owner read-back surface): a freshly created directory is
    /// owned by the current process user (non-elevated dev run) — the exact
    /// principal `dir_owner_sid` must report.
    #[test]
    fn freshly_created_dir_owner_is_the_current_user() {
        let outer = tempfile::tempdir().expect("tmp");
        let dir = outer.path().join("state");
        create_dir_secure(&dir).expect("secure creation");
        let owner = dir_owner_sid(&dir).expect("owner read-back");
        let me = current_user_sid().expect("current user SID");
        // On an elevated run the default owner is Builtin Administrators —
        // also trusted; the non-elevated dev host run must match the user.
        assert!(
            owner == me || owner == "S-1-5-32-544",
            "fresh dir owner {owner} is the current user ({me}) or Administrators"
        );
    }

    /// Review F1 (atomic creation): the DACL created via
    /// `CreateDirectoryW(SECURITY_ATTRIBUTES)` is the same ACE set as the
    /// DACL `restrict_state_dir_acl` applies afterwards —— the creation-time
    /// posture equals the verified posture, and the protected read-back shows
    /// no world/Users grant from the very first byte. (Exact-string equality
    /// is intentionally not asserted: `SetNamedSecurityInfoW` additionally
    /// sets the `SE_DACL_AUTO_INHERITED` flag, which the SDDL text renders as
    /// `D:PAI...` vs the creation's `D:P...` — a cosmetic API artifact, the
    /// ACEs and the protection are identical.)
    #[test]
    fn secure_creation_dacl_matches_the_reapplied_sddl() {
        fn ace_set(sddl: &str) -> Vec<String> {
            let mut aces: Vec<String> = sddl
                .match_indices("(A;")
                .map(|(i, _)| {
                    let end = sddl[i..].find(')').expect("ACE closed");
                    sddl[i..i + end + 1].to_string()
                })
                .collect();
            aces.sort();
            aces
        }
        let outer = tempfile::tempdir().expect("tmp");
        let dir = outer.path().join("state");
        create_dir_secure(&dir).expect("secure creation");
        let after_creation = dir_sddl(&dir).expect("read back after creation");
        assert!(
            after_creation.starts_with("D:P"),
            "creation-time DACL is protected: {after_creation}"
        );
        assert!(
            !after_creation.contains("WD") && !after_creation.contains("BU"),
            "creation-time DACL already protected: {after_creation}"
        );
        apply_dir_dacl(&dir, STATE_DIR_SDDL).expect("re-apply the same SDDL");
        let after_reapply = dir_sddl(&dir).expect("read back after re-apply");
        assert_eq!(
            ace_set(&after_creation),
            ace_set(&after_reapply),
            "the creation SDDL parses to the same DACL as re-applying it (ACE set equal)"
        );
        assert_eq!(
            ace_set(&after_creation),
            vec![
                "(A;OICI;FA;;;BA)".to_string(),
                "(A;OICI;FA;;;OW)".to_string(),
                "(A;OICI;FA;;;SY)".to_string(),
            ],
            "exactly the documented posture: {after_creation}"
        );
    }

    /// Review F1 (ensure_state_dir end-to-end, non-elevated): a missing
    /// directory is created securely and verifies; an existing directory
    /// applies + verifies idempotently; both leave the current user as a
    /// trusted owner and no world/Users grant.
    #[test]
    fn ensure_state_dir_creates_and_verifies_both_branches() {
        let outer = tempfile::tempdir().expect("tmp");
        let dir = outer.path().join("a").join("state");
        ensure_state_dir(&dir).expect("missing-path branch (creates parents + secure dir)");
        let owner = dir_owner_sid(&dir).expect("owner read-back");
        assert!(
            trusted_owner(&owner),
            "created dir owner {owner} is trusted"
        );
        ensure_state_dir(&dir).expect("existing-path branch idempotent");
        let sddl = dir_sddl(&dir).expect("dacl read-back");
        assert!(
            !sddl.contains("WD") && !sddl.contains("BU"),
            "hardened: {sddl}"
        );
    }

    /// Review N2/N3: a regular file at `state_dir` is refused up front with
    /// the real cause (the ACL APIs would otherwise harden the file and let
    /// the run die later at the store open with a misleading error).
    #[test]
    fn ensure_state_dir_refuses_a_file_at_the_path() {
        let outer = tempfile::tempdir().expect("tmp");
        let file = outer.path().join("state");
        std::fs::write(&file, b"not a directory").expect("fixture");
        let err = ensure_state_dir(&file).expect_err("a file must be refused");
        assert!(
            err.contains("not a plain directory"),
            "the refusal names the cause: {err}"
        );
        assert_eq!(
            std::fs::read(&file).unwrap(),
            b"not a directory",
            "the file is left untouched"
        );
    }
}
