//! Route configuration adapter (docs/design.md §2.3: Linux rtnetlink /16
//! pool pointing at the TUN + rp_filter=1).
//!
//! Client and server (§2.2 "the server is itself a peer") share one plan:
//! - the interface gets the local VIP (/32);
//! - the `100.64.0.0/16` pool route points at the TUN (innernet shape; the
//!   /10 full-pool route is left to deployment to widen as needed);
//! - `rp_filter=1` strict reverse-path filtering (RFC 3704 language,
//!   innernet's official recommendation, vpn-mesh §3.3).
//!
//! Platform matrix (§2.3):
//! - **Linux**: rtnetlink 0.23 (address + route) + writing 1 to
//!   `/proc/sys/net/ipv4/conf/*/rp_filter`; the server additionally clears
//!   `send_redirects` ([`disable_send_redirects`], §2.3 kernel forwarding);
//! - **Windows**: IP Helper API (iphlpapi) — `CreateUnicastIpAddressEntry`
//!   for the VIP/32 + `CreateIpForwardEntry2` for the pool as an on-link
//!   route on the wintun interface (no netsh/route.exe subprocess; an API
//!   failure names the manual equivalents). Address and route belong to the
//!   adapter, so they disappear with it at teardown; both steps are
//!   idempotent (an already-present entry is kept). The same administrator
//!   boundary as creating the adapter;
//! - macOS/Android/iOS: utun / VpnService.Builder parameters designed
//!   against the tun-rs platform matrix, unverified (§7-M3 "no macOS device
//!   ⇒ marked unverified").

use std::fmt;
use std::io;
use std::net::Ipv4Addr;

/// Virtual network pool (RFC 6598 CGNAT range, §2.1); routes start at /16
/// (§2.3 "/16 pool pointing at the TUN").
pub const VIP_POOL: (Ipv4Addr, u8) = (Ipv4Addr::new(100, 64, 0, 0), 16);

/// Log-line suffix stating the reverse-path-filter side effect — only the
/// Linux arm has one (`rp_filter=1`); the other adapters change nothing
/// beyond the address and the route.
pub const RP_FILTER_NOTE: &str = if cfg!(target_os = "linux") {
    " + rp_filter=1"
} else {
    ""
};

/// Route configuration plan.
#[derive(Debug, Clone)]
pub struct RoutePlan {
    /// TUN interface name.
    pub ifname: String,
    /// Local VIP (interface address, /32).
    pub local_vip: Ipv4Addr,
    /// Destination pool pointing at the TUN.
    pub pool: (Ipv4Addr, u8),
}

impl RoutePlan {
    /// Construct with the default pool.
    pub fn new(ifname: &str, local_vip: Ipv4Addr) -> Self {
        RoutePlan {
            ifname: ifname.into(),
            local_vip,
            pool: VIP_POOL,
        }
    }
}

/// Route configuration error.
#[derive(Debug)]
pub enum RouteError {
    /// Underlying IO (/proc write failure, etc.).
    Io(io::Error),
    /// rtnetlink (Linux only).
    #[cfg(target_os = "linux")]
    Netlink(String),
    /// `/proc/sys` write failure (Linux only; names the file and the manual
    /// equivalent).
    #[cfg(target_os = "linux")]
    Sysctl(String),
    /// Windows IP Helper API failure (names the failing call + the manual
    /// equivalent).
    #[cfg(windows)]
    Win32(String),
    /// Platform path not implemented / deferred to a later milestone (msg
    /// says where it went).
    Unsupported(String),
}

impl fmt::Display for RouteError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RouteError::Io(e) => write!(f, "route: io: {e}"),
            #[cfg(target_os = "linux")]
            RouteError::Netlink(m) => write!(f, "route: netlink: {m}"),
            #[cfg(target_os = "linux")]
            RouteError::Sysctl(m) => write!(f, "route: sysctl: {m}"),
            #[cfg(windows)]
            RouteError::Win32(m) => write!(f, "route: win32: {m}"),
            RouteError::Unsupported(m) => write!(f, "route: unsupported: {m}"),
        }
    }
}

impl std::error::Error for RouteError {}

impl From<io::Error> for RouteError {
    fn from(e: io::Error) -> Self {
        RouteError::Io(e)
    }
}

/// Apply the route plan (platform dispatch; idempotent — replace semantics,
/// session re-establishment does not accumulate duplicates).
///
/// async: the Linux path uses rtnetlink's tokio integration (all callers are
/// inside a runtime context — server::run / the client main loop; avoids
/// nested runtimes).
pub async fn apply(plan: &RoutePlan) -> Result<(), RouteError> {
    #[cfg(target_os = "linux")]
    {
        apply_linux(plan).await
    }
    #[cfg(windows)]
    {
        win32::apply(plan)
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        let _ = plan;
        Err(RouteError::Unsupported(format!(
            "route configuration not implemented on this platform (macOS utun / mobile \
             VpnService parameters, §2.3); plan: ifname={} vip={}",
            plan.ifname, plan.local_vip
        )))
    }
}

/// Enable IPv4 forwarding on the TUN interface — the **server's** relay
/// prerequisite (§2.2: every inbound session packet is injected into the
/// TUN, and the kernel forwards it to the destination device's session; a
/// packet for the server's own VIP is delivered locally and needs nothing).
///
/// Windows disables forwarding on every interface by default — measured on a
/// real host: device<->server traffic passed while device<->device lost
/// 100% — so the server data plane turns it on for **its own adapter only**
/// (a per-interface setting; nothing else on the host starts routing).
/// On Linux forwarding is the per-namespace `net.ipv4.ip_forward`, a host
/// setting the deployment owns (`deploy/systemd/flock-server.service`), so
/// there is no per-interface call to make there.
#[cfg(windows)]
pub fn enable_forwarding(alias: &str) -> Result<(), RouteError> {
    win32::enable_forwarding(alias)
}

/// Prefix length → dotted mask (named in the manual equivalents the Windows
/// error message carries; not referenced by Linux builds).
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn pool_mask(prefix: u8) -> Ipv4Addr {
    if prefix == 0 {
        return Ipv4Addr::UNSPECIFIED;
    }
    let bits = u32::MAX << (32 - prefix.min(32));
    Ipv4Addr::from(bits)
}

// ============================================================================
// Linux: rtnetlink + /proc sysctl
// ============================================================================

#[cfg(target_os = "linux")]
async fn apply_linux(plan: &RoutePlan) -> Result<(), RouteError> {
    use futures::StreamExt as _;
    use rtnetlink::{new_connection, RouteMessageBuilder};

    let (conn, handle, _rx) =
        new_connection().map_err(|e| RouteError::Netlink(format!("connect: {e}")))?;
    tokio::spawn(conn);

    // 1) ifindex (the interface was already created by TunDevice::open).
    let mut links = handle
        .link()
        .get()
        .match_name(plan.ifname.clone())
        .execute();
    let ifindex = match links.next().await {
        Some(Ok(msg)) => msg.header.index,
        _ => {
            return Err(RouteError::Netlink(format!(
                "interface {} does not exist (TUN not created?)",
                plan.ifname
            )))
        }
    };
    if ifindex == 0 {
        return Err(RouteError::Netlink(format!(
            "interface {} has ifindex=0",
            plan.ifname
        )));
    }

    // 2) Interface address vip/32 (replace = idempotent).
    handle
        .address()
        .add(ifindex, std::net::IpAddr::V4(plan.local_vip), 32)
        .replace()
        .execute()
        .await
        .map_err(|e| RouteError::Netlink(format!("addr add {}: {e}", plan.local_vip)))?;

    // 3) Pool route → TUN (replace = idempotent; scope-link semantics are
    //    carried by the dev route).
    let route = RouteMessageBuilder::<Ipv4Addr>::new()
        .destination_prefix(plan.pool.0, plan.pool.1)
        .output_interface(ifindex)
        .build();
    handle
        .route()
        .add(route)
        .replace()
        .execute()
        .await
        .map_err(|e| {
            RouteError::Netlink(format!("route add {}/{}: {e}", plan.pool.0, plan.pool.1))
        })?;

    // 4) rp_filter=1 (strict reverse-path filtering; all + this interface,
    //    innernet's recommendation).
    //    /proc/sys is read-only in unprivileged containers ⇒ warn, do not
    //    fail (deployment backstops with namespaced sysctls: compose
    //    `sysctls: net.ipv4.conf.{all,default}.rp_filter=1`; the
    //    host/privileged path takes effect from this write).
    set_rp_filter("all");
    set_rp_filter(&plan.ifname);
    Ok(())
}

#[cfg(target_os = "linux")]
fn set_rp_filter(iface: &str) {
    if let Err(e) = write_devconf(iface, "rp_filter", "1") {
        eprintln!(
            "route: rp_filter write to /proc/sys/net/ipv4/conf/{iface}/rp_filter failed ({e}; \
             /proc/sys is read-only in unprivileged containers — deployment backstops with \
             sysctls)"
        );
    }
}

/// Write `value` to `/proc/sys/net/ipv4/conf/<iface>/<key>` unless the file
/// already holds it. The `Err` is the write's (read-only `/proc/sys` in
/// unprivileged containers, an interface that does not exist).
#[cfg(target_os = "linux")]
fn write_devconf(iface: &str, key: &str, value: &str) -> io::Result<()> {
    let path = format!("/proc/sys/net/ipv4/conf/{iface}/{key}");
    if let Ok(cur) = std::fs::read_to_string(&path) {
        if cur.trim() == value {
            return Ok(());
        }
    }
    std::fs::write(&path, format!("{value}\n"))
}

/// Stop the kernel from sending ICMP redirects for traffic the **server**
/// forwards back out of the TUN — the Linux counterpart of the Windows
/// installer's firewall rule `Flock VPN (no ICMP redirect)`.
///
/// A router that forwards a packet out the interface it arrived on tells the
/// sender so with an ICMP redirect. For this relay the "better route" it
/// advertises is the same tunnel, so the message is pure noise — and `ping`
/// counts each one as an error and stops early (measured on a Linux server: a
/// client<->client `ping` read `+N errors` although every reply arrived; the
/// Linux stack rate-limits them, which is why the earlier Linux test logs
/// showed none). The kernel's switch is `IN_DEV_TX_REDIRECTS` = **all OR
/// device** (`include/linux/inetdevice.h`), so clearing the tun alone
/// changes nothing while `all` is 1 (measured) — both are cleared. `all` is
/// namespace-wide: on a host this machine stops sending redirects for its
/// other interfaces too while the server runs (the same trade-off as the
/// host-wide Windows rule).
///
/// `/proc/sys` is read-only in unprivileged containers ⇒ the deployment
/// backstops with namespaced sysctls there (compose `sysctls:
/// net.ipv4.conf.{all,default}.send_redirects=0`).
#[cfg(target_os = "linux")]
pub fn disable_send_redirects(ifname: &str) -> Result<(), RouteError> {
    for iface in ["all", ifname] {
        if write_devconf(iface, "send_redirects", "0").is_err() {
            return Err(RouteError::Sysctl(format!(
                "cannot write 0 to /proc/sys/net/ipv4/conf/{iface}/send_redirects (manual \
                 equivalent, root: sysctl -w net.ipv4.conf.{iface}.send_redirects=0; \
                 unprivileged containers: compose sysctls \
                 net.ipv4.conf.{{all,default}}.send_redirects=0)"
            )));
        }
    }
    Ok(())
}

// ============================================================================
// Windows: IP Helper API (iphlpapi)
// ============================================================================

/// The Windows arm of [`apply`]: VIP/32 address + the pool as an on-link
/// route, both through the IP Helper API (the same call shapes tun-rs uses
/// to configure addresses on the wintun adapter). No netsh/route.exe
/// subprocess: locale-independent errors, no command-line parsing.
#[cfg(windows)]
mod win32 {
    use std::net::Ipv4Addr;

    use windows_sys::Win32::Foundation::{ERROR_OBJECT_ALREADY_EXISTS, NO_ERROR};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        ConvertInterfaceAliasToLuid, ConvertInterfaceLuidToIndex, CreateIpForwardEntry2,
        CreateUnicastIpAddressEntry, GetIpInterfaceEntry, InitializeIpForwardEntry,
        InitializeUnicastIpAddressEntry, SetIpInterfaceEntry, MIB_IPFORWARD_ROW2,
        MIB_IPINTERFACE_ROW, MIB_UNICASTIPADDRESS_ROW,
    };
    use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;
    use windows_sys::Win32::Networking::WinSock::{
        IpDadStatePreferred, NlroManual, AF_INET, MIB_IPPROTO_NETMGMT, SOCKADDR_INET,
    };

    use super::{pool_mask, RouteError, RoutePlan};

    /// Pool-route metric (the value the manual `route add … metric` form
    /// names; the Linux path leaves the kernel default 0).
    const POOL_ROUTE_METRIC: u32 = 5;

    /// On-link length of the local VIP: /32 installs no automatic subnet
    /// route — the explicit pool route is the only one installed, the same
    /// end state as the Linux plan.
    const VIP_ON_LINK_PREFIX: u8 = 32;

    /// IPv4 socket address (family set; port 0) for the MIB rows. Starts
    /// from the zeroed union (the Ipv6 arm is all-zero too), so only the two
    /// meaningful fields of the Ipv4 arm need writing.
    fn sockaddr_v4(addr: Ipv4Addr) -> SOCKADDR_INET {
        let mut sa = SOCKADDR_INET::default();
        sa.Ipv4.sin_family = AF_INET;
        sa.Ipv4.sin_addr.S_un.S_addr = u32::from_ne_bytes(addr.octets());
        sa
    }

    /// Unicast-address row: VIP/32 on the interface, preferred immediately
    /// (no duplicate-address-detection wait before the address is usable).
    pub(super) fn address_row(vip: Ipv4Addr, index: u32) -> MIB_UNICASTIPADDRESS_ROW {
        let mut row = MIB_UNICASTIPADDRESS_ROW::default();
        // SAFETY: `row` is a valid, fully-initialized (zeroed) MIB row.
        unsafe { InitializeUnicastIpAddressEntry(&mut row) };
        row.InterfaceIndex = index;
        row.Address = sockaddr_v4(vip);
        row.OnLinkPrefixLength = VIP_ON_LINK_PREFIX;
        row.DadState = IpDadStatePreferred;
        row
    }

    /// Forwarding row: `pool/16` on-link through the interface (next hop
    /// 0.0.0.0), user-added (`NETMGMT`/manual origin so it is not treated as
    /// a stack-owned route).
    pub(super) fn forward_row(plan: &RoutePlan, index: u32) -> MIB_IPFORWARD_ROW2 {
        let mut row = MIB_IPFORWARD_ROW2::default();
        // SAFETY: `row` is a valid, fully-initialized (zeroed) MIB row.
        unsafe { InitializeIpForwardEntry(&mut row) };
        row.InterfaceIndex = index;
        row.DestinationPrefix.Prefix = sockaddr_v4(plan.pool.0);
        row.DestinationPrefix.PrefixLength = plan.pool.1;
        // `InitializeIpForwardEntry` leaves SitePrefixLength at an illegal
        // 255; it must not exceed the destination prefix length or
        // `CreateIpForwardEntry2` answers ERROR_INVALID_PARAMETER.
        row.SitePrefixLength = 0;
        // An on-link route names the interface, not a next hop — the
        // address family still has to be set for the row to be accepted.
        row.NextHop = sockaddr_v4(Ipv4Addr::UNSPECIFIED);
        row.Metric = POOL_ROUTE_METRIC;
        row.Protocol = MIB_IPPROTO_NETMGMT;
        row.Origin = NlroManual;
        row
    }

    /// Interface index of the wintun adapter (by alias = the TUN name).
    fn interface_index(alias: &str) -> Result<u32, RouteError> {
        let wide: Vec<u16> = alias.encode_utf16().chain(Some(0)).collect();
        let mut luid = NET_LUID_LH::default();
        // SAFETY: `wide` is NUL-terminated and outlives the call; `luid` is
        // a valid out-pointer.
        let code = unsafe { ConvertInterfaceAliasToLuid(wide.as_ptr(), &mut luid) };
        if code != NO_ERROR {
            return Err(RouteError::Win32(format!(
                "interface lookup for {:?} (ConvertInterfaceAliasToLuid): {}",
                alias,
                std::io::Error::from_raw_os_error(code as i32)
            )));
        }
        let mut index = 0u32;
        // SAFETY: `luid` was filled by the call above; `index` is a valid
        // out-pointer.
        let code = unsafe { ConvertInterfaceLuidToIndex(&luid, &mut index) };
        if code != NO_ERROR {
            return Err(RouteError::Win32(format!(
                "interface index for {alias:?} (ConvertInterfaceLuidToIndex): {}",
                std::io::Error::from_raw_os_error(code as i32)
            )));
        }
        Ok(index)
    }

    /// A failed mutating call names its manual equivalents (what an
    /// administrator would otherwise type by hand).
    fn api_error(plan: &RoutePlan, index: u32, call: &str, code: u32) -> RouteError {
        RouteError::Win32(format!(
            "{call}: {} (manual equivalent, elevated: netsh interface ipv4 add address \
             name=\"{alias}\" addr={vip} mask=255.255.255.255 store=active; route add {pool} \
             mask {mask} 0.0.0.0 IF {index} metric {metric})",
            std::io::Error::from_raw_os_error(code as i32),
            alias = plan.ifname,
            vip = plan.local_vip,
            pool = plan.pool.0,
            mask = pool_mask(plan.pool.1),
            metric = POOL_ROUTE_METRIC,
        ))
    }

    /// Apply the plan: (1) VIP/32 address, (2) pool on-link route. Both
    /// steps keep an already-present entry (the plan is constant, so
    /// "exists" and "replaced" leave the same end state).
    pub(super) fn apply(plan: &RoutePlan) -> Result<(), RouteError> {
        let index = interface_index(&plan.ifname)?;

        let addr = address_row(plan.local_vip, index);
        // SAFETY: `addr` is an initialized MIB row; the call only reads it.
        let code = unsafe { CreateUnicastIpAddressEntry(&addr) };
        if code != NO_ERROR && code != ERROR_OBJECT_ALREADY_EXISTS {
            return Err(api_error(plan, index, "CreateUnicastIpAddressEntry", code));
        }

        let route = forward_row(plan, index);
        // SAFETY: `route` is an initialized MIB row; the call only reads it.
        let code = unsafe { CreateIpForwardEntry2(&route) };
        if code != NO_ERROR && code != ERROR_OBJECT_ALREADY_EXISTS {
            return Err(api_error(plan, index, "CreateIpForwardEntry2", code));
        }
        Ok(())
    }

    /// Enable IPv4 forwarding on the interface (the server's relay
    /// prerequisite, §2.2 — see the module-level [`enable_forwarding`]).
    /// Idempotent: enabling an already-enabled interface is the same end
    /// state.
    pub(super) fn enable_forwarding(alias: &str) -> Result<(), RouteError> {
        let index = interface_index(alias)?;
        let mut row = MIB_IPINTERFACE_ROW {
            Family: AF_INET,
            InterfaceIndex: index,
            ..Default::default()
        };
        // SAFETY: in/out parameter, initialized by the call itself.
        let code = unsafe { GetIpInterfaceEntry(&mut row) };
        if code != NO_ERROR {
            return Err(RouteError::Win32(format!(
                "GetIpInterfaceEntry({alias}, IPv4): {}",
                std::io::Error::from_raw_os_error(code as i32)
            )));
        }
        row.ForwardingEnabled = true;
        // `GetIpInterfaceEntry` hands back the site prefix length, which
        // `SetIpInterfaceEntry` rejects for IPv4: reset it before writing.
        row.SitePrefixLength = 0;
        // SAFETY: as above.
        let code = unsafe { SetIpInterfaceEntry(&mut row) };
        if code != NO_ERROR {
            return Err(RouteError::Win32(format!(
                "SetIpInterfaceEntry(forwarding) on {alias}: {} (manual equivalent, elevated: \
                 netsh interface ipv4 set interface name=\"{alias}\" forwarding=enabled)",
                std::io::Error::from_raw_os_error(code as i32)
            )));
        }
        Ok(())
    }
}

// ============================================================================
// Unit tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plan_defaults_to_100_64_slash16() {
        let p = RoutePlan::new("tun0", Ipv4Addr::new(100, 64, 0, 2));
        assert_eq!(p.pool, (Ipv4Addr::new(100, 64, 0, 0), 16), "§2.3 /16 pool");
        assert_eq!(p.local_vip, Ipv4Addr::new(100, 64, 0, 2));
    }

    #[test]
    fn pool_mask_dotted() {
        assert_eq!(pool_mask(16), Ipv4Addr::new(255, 255, 0, 0));
        assert_eq!(pool_mask(10), Ipv4Addr::new(255, 192, 0, 0));
        assert_eq!(pool_mask(32), Ipv4Addr::new(255, 255, 255, 255));
    }

    /// Hosts with no route adapter at all (macOS): apply must fail
    /// explicitly (never silently pretend success).
    #[cfg(not(any(target_os = "linux", windows)))]
    #[tokio::test]
    async fn other_platform_apply_is_explicit_unsupported() {
        let p = RoutePlan::new("utun3", Ipv4Addr::new(100, 64, 0, 2));
        match apply(&p).await {
            Err(RouteError::Unsupported(msg)) => {
                assert!(msg.contains("not implemented"), "{msg}");
            }
            other => panic!("expected Unsupported, got {other:?}"),
        }
    }

    /// Windows arm (host test surface, no administrator needed): the MIB
    /// rows carry exactly the plan, and an unknown adapter alias fails at
    /// the lookup — before any state is touched.
    #[cfg(windows)]
    mod win32_arm {
        use windows_sys::Win32::Networking::WinSock::{
            IpDadStatePreferred, NlroManual, AF_INET, MIB_IPPROTO_NETMGMT,
        };

        use super::{win32, Ipv4Addr, RouteError, RoutePlan};

        fn s_addr(sa: windows_sys::Win32::Networking::WinSock::SOCKADDR_INET) -> u32 {
            // SAFETY: reading the Ipv4 arm of a union written as Ipv4.
            unsafe { sa.Ipv4.sin_addr.S_un.S_addr }
        }

        fn family(sa: windows_sys::Win32::Networking::WinSock::SOCKADDR_INET) -> u16 {
            // SAFETY: as above.
            unsafe { sa.Ipv4.sin_family }
        }

        #[test]
        fn rows_carry_the_plan() {
            let plan = RoutePlan::new("Flock VPN", Ipv4Addr::new(100, 64, 0, 7));
            let addr = win32::address_row(plan.local_vip, 42);
            assert_eq!(addr.InterfaceIndex, 42);
            assert_eq!(family(addr.Address), AF_INET);
            assert_eq!(s_addr(addr.Address), u32::from_ne_bytes([100, 64, 0, 7]));
            assert_eq!(
                addr.OnLinkPrefixLength, 32,
                "VIP/32: no automatic subnet route"
            );
            assert_eq!(addr.DadState, IpDadStatePreferred);

            let route = win32::forward_row(&plan, 42);
            assert_eq!(route.InterfaceIndex, 42);
            assert_eq!(family(route.DestinationPrefix.Prefix), AF_INET);
            assert_eq!(
                s_addr(route.DestinationPrefix.Prefix),
                u32::from_ne_bytes([100, 64, 0, 0])
            );
            assert_eq!(route.DestinationPrefix.PrefixLength, 16, "§2.3 /16 pool");
            assert_eq!(
                family(route.NextHop),
                AF_INET,
                "the family must be set on an on-link next hop"
            );
            assert_eq!(s_addr(route.NextHop), 0, "on-link: no next hop");
            assert_eq!(
                route.SitePrefixLength, 0,
                "must not exceed the destination prefix length"
            );
            assert_eq!(route.Metric, 5);
            assert_eq!(route.Protocol, MIB_IPPROTO_NETMGMT);
            assert_eq!(route.Origin, NlroManual);
        }

        #[test]
        fn unknown_adapter_fails_at_the_lookup() {
            let plan = RoutePlan::new("flock-no-such-adapter-7f3a", Ipv4Addr::new(100, 64, 0, 7));
            let rt = tokio::runtime::Builder::new_current_thread()
                .build()
                .unwrap();
            let err = rt
                .block_on(super::apply(&plan))
                .expect_err("an unknown adapter alias must fail");
            assert!(matches!(err, RouteError::Win32(_)), "{err:?}");
            let msg = err.to_string();
            assert!(msg.contains("flock-no-such-adapter-7f3a"), "{msg}");
            assert!(msg.contains("ConvertInterfaceAliasToLuid"), "{msg}");
        }

        /// The relay prerequisite is switched per interface; an unknown
        /// alias fails at the same lookup before any state is touched (no
        /// administrator needed for this path either).
        #[test]
        fn enable_forwarding_unknown_adapter_fails_at_the_lookup() {
            let err = win32::enable_forwarding("flock-no-such-adapter-7f3a")
                .expect_err("an unknown adapter alias must fail");
            let msg = err.to_string();
            assert!(msg.contains("flock-no-such-adapter-7f3a"), "{msg}");
            assert!(msg.contains("ConvertInterfaceAliasToLuid"), "{msg}");
        }
    }
}
