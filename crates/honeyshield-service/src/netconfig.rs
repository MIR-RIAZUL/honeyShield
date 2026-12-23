use std::ffi::c_void;
use std::net::{IpAddr, Ipv4Addr};
use std::thread;
use std::time::{Duration, Instant};

use honeyshield_core::{list_active_adapter_dns, CidrPrefix};
use honeyshield_shared::{DnsLeakMode, ProtectionPolicy};
use windows_sys::core::GUID;
use windows_sys::Win32::Foundation::{FreeLibrary, ERROR_OBJECT_ALREADY_EXISTS, HANDLE};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    CancelMibChangeNotify2, ConvertInterfaceLuidToGuid, CreateIpForwardEntry2,
    CreateUnicastIpAddressEntry, DeleteIpForwardEntry2, FreeMibTable, GetIfEntry2,
    GetIpForwardTable2, GetIpInterfaceEntry, GetUnicastIpAddressEntry, GetUnicastIpAddressTable,
    InitializeIpForwardEntry, InitializeIpInterfaceEntry, InitializeUnicastIpAddressEntry,
    NotifyIpInterfaceChange, SetIpInterfaceEntry, MIB_IF_ROW2, MIB_IPFORWARD_ROW2,
    MIB_IPFORWARD_TABLE2, MIB_IPINTERFACE_ROW, MIB_NOTIFICATION_TYPE, MIB_UNICASTIPADDRESS_ROW,
    MIB_UNICASTIPADDRESS_TABLE,
};
use windows_sys::Win32::NetworkManagement::Ndis::{
    IfOperStatusUp, MediaConnectStateConnected, NET_LUID_LH,
};
use windows_sys::Win32::Networking::WinSock::{IpDadStatePreferred, AF_INET, AF_INET6, AF_UNSPEC};
use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};

// Verified directly in Windows SDK 10.0.26100.0 netioapi.h (lines 3169-3350):
const DNS_INTERFACE_SETTINGS_VERSION1: u32 = 1;
const DNS_INTERFACE_SETTINGS_VERSION3: u32 = 3;
const DNS_SETTING_IPV6: u64 = 0x0001;
const DNS_SETTING_NAMESERVER: u64 = 0x0002;
const DNS_SETTING_SEARCHLIST: u64 = 0x0004;
const DNS_SETTING_DOH: u64 = 0x1000;
const DNS_SETTING_DOT: u64 = 0x10000;
const DNS_DOH_SERVER_SETTINGS_ENABLE_AUTO: u64 = 0x0001;
const DNS_DOH_SERVER_SETTINGS_ENABLE: u64 = 0x0002;
const DNS_DOT_SERVER_SETTINGS_ENABLE: u64 = 0x0001;
const DNS_SERVER_PROPERTY_DOH: u32 = 1;
const DNS_SERVER_PROPERTY_DOT: u32 = 2;

#[repr(C)]
struct DnsInterfaceSettingsV1 {
    version: u32,
    flags: u64,
    domain: *mut u16,
    name_server: *mut u16,
    search_list: *mut u16,
    registration_enabled: u32,
    register_adapter_name: u32,
    enable_llmnr: u32,
    query_adapter_name: u32,
    profile_name_server: *mut u16,
}

#[repr(C)]
struct DnsDohServerSettings {
    template: *mut u16,
    flags: u64,
}

#[repr(C)]
struct DnsDotServerSettings {
    hostname: *mut u16,
    flags: u64,
    port: u16,
}

#[repr(C)]
union DnsServerPropertyUnion {
    doh_settings: *mut DnsDohServerSettings,
    dot_settings: *mut DnsDotServerSettings,
}

#[repr(C)]
struct DnsServerProperty {
    version: u32,
    server_index: u32,
    prop_type: u32,
    property: DnsServerPropertyUnion,
}

#[repr(C)]
struct DnsInterfaceSettingsV3 {
    version: u32,
    flags: u64,
    domain: *mut u16,
    name_server: *mut u16,
    search_list: *mut u16,
    registration_enabled: u32,
    register_adapter_name: u32,
    enable_llmnr: u32,
    query_adapter_name: u32,
    profile_name_server: *mut u16,
    disable_unconstrained_queries: u32,
    supplemental_search_list: *mut u16,
    c_server_properties: u32,
    server_properties: *mut DnsServerProperty,
    c_profile_server_properties: u32,
    profile_server_properties: *mut DnsServerProperty,
}

type SetInterfaceDnsSettingsFn =
    unsafe extern "system" fn(interface: GUID, settings: *const std::ffi::c_void) -> u32;
type DnsFlushResolverCacheFn = unsafe extern "system" fn() -> i32;

pub unsafe fn configure_interface_addresses(
    luid: NET_LUID_LH,
    addresses: &[CidrPrefix],
) -> Result<(), String> {
    for addr in addresses {
        let mut row: MIB_UNICASTIPADDRESS_ROW = std::mem::zeroed();
        InitializeUnicastIpAddressEntry(&mut row);
        row.InterfaceLuid = luid;
        row.DadState = IpDadStatePreferred;
        row.OnLinkPrefixLength = addr.prefix_len;
        match addr.addr {
            IpAddr::V4(v4) => {
                row.Address.Ipv4.sin_family = AF_INET;
                row.Address.Ipv4.sin_addr.S_un.S_addr = u32::from_ne_bytes(v4.octets());
            }
            IpAddr::V6(v6) => {
                row.Address.Ipv6.sin6_family = AF_INET6;
                row.Address.Ipv6.sin6_addr.u.Byte = v6.octets();
            }
        }
        let err = CreateUnicastIpAddressEntry(&row);
        if err != 0 && err != ERROR_OBJECT_ALREADY_EXISTS {
            return Err(format!("CreateUnicastIpAddressEntry failed: Win32 {err}"));
        }
    }
    Ok(())
}

pub unsafe fn wait_for_address_preferred(luid: NET_LUID_LH, primary: Option<CidrPrefix>) {
    let Some(addr) = primary else {
        return;
    };
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(3) {
        let mut row: MIB_UNICASTIPADDRESS_ROW = std::mem::zeroed();
        InitializeUnicastIpAddressEntry(&mut row);
        row.InterfaceLuid = luid;
        match addr.addr {
            IpAddr::V4(v4) => {
                row.Address.Ipv4.sin_family = AF_INET;
                row.Address.Ipv4.sin_addr.S_un.S_addr = u32::from_ne_bytes(v4.octets());
            }
            IpAddr::V6(v6) => {
                row.Address.Ipv6.sin6_family = AF_INET6;
                row.Address.Ipv6.sin6_addr.u.Byte = v6.octets();
            }
        }
        if GetUnicastIpAddressEntry(&mut row) == 0 && row.DadState == IpDadStatePreferred {
            return;
        }
        thread::sleep(Duration::from_millis(50));
    }
}

pub unsafe fn configure_interface_metric_mtu(
    luid: NET_LUID_LH,
    family: u16,
    mtu: u32,
) -> Result<(), String> {
    let mut row: MIB_IPINTERFACE_ROW = std::mem::zeroed();
    InitializeIpInterfaceEntry(&mut row);
    row.InterfaceLuid = luid;
    row.Family = family;
    let err = GetIpInterfaceEntry(&mut row);
    if err != 0 {
        return Err(format!(
            "GetIpInterfaceEntry(family={family}) failed: Win32 {err}"
        ));
    }
    row.UseAutomaticMetric = 0;
    row.Metric = 0;
    row.NlMtu = mtu;
    row.SitePrefixLength = 0;
    row.RouterDiscoveryBehavior = 0; // RouterDiscoveryDisabled
    row.DadTransmits = 0;
    row.ManagedAddressConfigurationSupported = 0;
    row.OtherStatefulConfigurationSupported = 0;
    let err = SetIpInterfaceEntry(&mut row);
    if err != 0 {
        return Err(format!(
            "SetIpInterfaceEntry(family={family}) failed: Win32 {err}"
        ));
    }
    Ok(())
}

pub unsafe fn add_route(luid: NET_LUID_LH, prefix: CidrPrefix) -> Result<(), String> {
    let mut row: MIB_IPFORWARD_ROW2 = std::mem::zeroed();
    InitializeIpForwardEntry(&mut row);
    row.InterfaceLuid = luid;
    row.DestinationPrefix.PrefixLength = prefix.prefix_len;
    match prefix.addr {
        IpAddr::V4(v4) => {
            row.DestinationPrefix.Prefix.si_family = AF_INET;
            row.DestinationPrefix.Prefix.Ipv4.sin_family = AF_INET;
            row.DestinationPrefix.Prefix.Ipv4.sin_addr.S_un.S_addr =
                u32::from_ne_bytes(v4.octets());
            row.NextHop.si_family = AF_INET;
        }
        IpAddr::V6(v6) => {
            row.DestinationPrefix.Prefix.si_family = AF_INET6;
            row.DestinationPrefix.Prefix.Ipv6.sin6_family = AF_INET6;
            row.DestinationPrefix.Prefix.Ipv6.sin6_addr.u.Byte = v6.octets();
            row.NextHop.si_family = AF_INET6;
        }
    }
    row.Metric = 0;
    let err = CreateIpForwardEntry2(&row);
    if err != 0 && err != ERROR_OBJECT_ALREADY_EXISTS {
        return Err(format!(
            "CreateIpForwardEntry2({}/{}) failed: Win32 {err}",
            prefix.addr, prefix.prefix_len
        ));
    }
    Ok(())
}

#[derive(Debug, Clone)]
pub struct PhysicalUplinkInfo {
    pub if_index: u32,
    pub luid_val: u64,
    pub gateway_v4: Option<Ipv4Addr>,
    pub local_v4: Option<Ipv4Addr>,
    pub dns_v4: Vec<Ipv4Addr>,
}

/// Discovers the lowest-metric physical IPv4 uplink (`0.0.0.0/0` route with valid gateway),
/// excluding the HoneyShield tunnel LUID so split direct routes & bypass proxy bind accurately.
pub fn discover_physical_uplink(exclude_luid_val: u64) -> Option<PhysicalUplinkInfo> {
    unsafe {
        let mut table: *mut MIB_IPFORWARD_TABLE2 = std::ptr::null_mut();
        if GetIpForwardTable2(AF_INET, &mut table) != 0 || table.is_null() {
            return None;
        }
        let count = (*table).NumEntries as usize;
        let rows = std::slice::from_raw_parts((*table).Table.as_ptr(), count);

        let mut best: Option<(u32, u64, u32, Ipv4Addr)> = None;
        for row in rows {
            if row.DestinationPrefix.PrefixLength != 0 {
                continue;
            }
            if row.InterfaceLuid.Value == 0 || row.InterfaceLuid.Value == exclude_luid_val {
                continue;
            }
            if row.NextHop.si_family != AF_INET {
                continue;
            }
            let gw = Ipv4Addr::from(row.NextHop.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes());
            if gw.is_unspecified() {
                continue;
            }
            let mut if_row: MIB_IF_ROW2 = std::mem::zeroed();
            if_row.InterfaceLuid = row.InterfaceLuid;
            if GetIfEntry2(&mut if_row) != 0 || if_row.OperStatus != IfOperStatusUp {
                continue;
            }
            let cand = (
                row.Metric,
                row.InterfaceLuid.Value,
                if_row.InterfaceIndex,
                gw,
            );
            if best.as_ref().is_none_or(|b| cand.0 < b.0) {
                best = Some(cand);
            }
        }
        FreeMibTable(table.cast());

        let (_, luid_val, if_index, gw) = best?;

        let mut local_v4 = None;
        let mut addr_table: *mut MIB_UNICASTIPADDRESS_TABLE = std::ptr::null_mut();
        if GetUnicastIpAddressTable(AF_INET, &mut addr_table) == 0 && !addr_table.is_null() {
            let acount = (*addr_table).NumEntries as usize;
            let arows = std::slice::from_raw_parts((*addr_table).Table.as_ptr(), acount);
            for ar in arows {
                if ar.InterfaceLuid.Value == luid_val && ar.Address.si_family == AF_INET {
                    let ip = Ipv4Addr::from(ar.Address.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes());
                    if !ip.is_loopback() && !ip.is_unspecified() {
                        local_v4 = Some(ip);
                        break;
                    }
                }
            }
            FreeMibTable(addr_table.cast());
        }

        let mut dns_v4 = Vec::new();
        if let Ok(adapters) = list_active_adapter_dns() {
            for ad in adapters {
                if !ad.friendly_name.eq_ignore_ascii_case("HoneyShield") {
                    for d in ad.dns_servers {
                        if let IpAddr::V4(v4) = d {
                            if !dns_v4.contains(&v4) {
                                dns_v4.push(v4);
                            }
                        }
                    }
                }
            }
        }

        Some(PhysicalUplinkInfo {
            if_index,
            luid_val,
            gateway_v4: Some(gw),
            local_v4,
            dns_v4,
        })
    }
}

pub unsafe fn interface_if_index_and_ipv4(luid: NET_LUID_LH) -> (Option<u32>, Option<Ipv4Addr>) {
    let mut if_row: MIB_IF_ROW2 = std::mem::zeroed();
    if_row.InterfaceLuid = luid;
    let if_idx = if GetIfEntry2(&mut if_row) == 0 {
        Some(if_row.InterfaceIndex)
    } else {
        None
    };

    let mut local_v4 = None;
    let mut addr_table: *mut MIB_UNICASTIPADDRESS_TABLE = std::ptr::null_mut();
    if GetUnicastIpAddressTable(AF_INET, &mut addr_table) == 0 && !addr_table.is_null() {
        let acount = (*addr_table).NumEntries as usize;
        let arows = std::slice::from_raw_parts((*addr_table).Table.as_ptr(), acount);
        for ar in arows {
            if ar.InterfaceLuid.Value == luid.Value && ar.Address.si_family == AF_INET {
                local_v4 = Some(Ipv4Addr::from(
                    ar.Address.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes(),
                ));
                break;
            }
        }
        FreeMibTable(addr_table.cast());
    }
    (if_idx, local_v4)
}

pub unsafe fn add_split_route(
    luid_val: u64,
    next_hop_v4: Option<Ipv4Addr>,
    prefix: CidrPrefix,
) -> Result<(), String> {
    let mut luid: NET_LUID_LH = std::mem::zeroed();
    luid.Value = luid_val;
    let mut row: MIB_IPFORWARD_ROW2 = std::mem::zeroed();
    InitializeIpForwardEntry(&mut row);
    row.InterfaceLuid = luid;
    row.DestinationPrefix.PrefixLength = prefix.prefix_len;
    match prefix.addr {
        IpAddr::V4(v4) => {
            row.DestinationPrefix.Prefix.si_family = AF_INET;
            row.DestinationPrefix.Prefix.Ipv4.sin_family = AF_INET;
            row.DestinationPrefix.Prefix.Ipv4.sin_addr.S_un.S_addr =
                u32::from_ne_bytes(v4.octets());
            row.NextHop.si_family = AF_INET;
            if let Some(nh) = next_hop_v4 {
                row.NextHop.Ipv4.sin_family = AF_INET;
                row.NextHop.Ipv4.sin_addr.S_un.S_addr = u32::from_ne_bytes(nh.octets());
            }
        }
        IpAddr::V6(v6) => {
            row.DestinationPrefix.Prefix.si_family = AF_INET6;
            row.DestinationPrefix.Prefix.Ipv6.sin6_family = AF_INET6;
            row.DestinationPrefix.Prefix.Ipv6.sin6_addr.u.Byte = v6.octets();
            row.NextHop.si_family = AF_INET6;
        }
    }
    row.Metric = 0;
    let err = CreateIpForwardEntry2(&row);
    if err != 0 && err != ERROR_OBJECT_ALREADY_EXISTS {
        return Err(format!(
            "CreateIpForwardEntry2(split {}/{}) failed: Win32 {err}",
            prefix.addr, prefix.prefix_len
        ));
    }
    Ok(())
}

pub unsafe fn delete_split_route(luid_val: u64, next_hop_v4: Option<Ipv4Addr>, prefix: CidrPrefix) {
    let mut luid: NET_LUID_LH = std::mem::zeroed();
    luid.Value = luid_val;
    let mut row: MIB_IPFORWARD_ROW2 = std::mem::zeroed();
    InitializeIpForwardEntry(&mut row);
    row.InterfaceLuid = luid;
    row.DestinationPrefix.PrefixLength = prefix.prefix_len;
    match prefix.addr {
        IpAddr::V4(v4) => {
            row.DestinationPrefix.Prefix.si_family = AF_INET;
            row.DestinationPrefix.Prefix.Ipv4.sin_family = AF_INET;
            row.DestinationPrefix.Prefix.Ipv4.sin_addr.S_un.S_addr =
                u32::from_ne_bytes(v4.octets());
            row.NextHop.si_family = AF_INET;
            if let Some(nh) = next_hop_v4 {
                row.NextHop.Ipv4.sin_family = AF_INET;
                row.NextHop.Ipv4.sin_addr.S_un.S_addr = u32::from_ne_bytes(nh.octets());
            }
        }
        IpAddr::V6(v6) => {
            row.DestinationPrefix.Prefix.si_family = AF_INET6;
            row.DestinationPrefix.Prefix.Ipv6.sin6_family = AF_INET6;
            row.DestinationPrefix.Prefix.Ipv6.sin6_addr.u.Byte = v6.octets();
            row.NextHop.si_family = AF_INET6;
        }
    }
    let _ = DeleteIpForwardEntry2(&row);
}

/// Checks if the interface LUID still exists and has operational + connected media status.
pub fn is_interface_up_and_present(luid: NET_LUID_LH) -> bool {
    unsafe {
        let mut row: MIB_IF_ROW2 = std::mem::zeroed();
        row.InterfaceLuid = luid;
        if GetIfEntry2(&mut row) != 0 {
            return false;
        }
        row.OperStatus == IfOperStatusUp && row.MediaConnectState == MediaConnectStateConnected
    }
}

/// Flushes Windows local DNS resolver cache (`DnsFlushResolverCache` in `dnsapi.dll`).
pub fn flush_dns_cache() -> bool {
    unsafe {
        let dll_w: Vec<u16> = "dnsapi.dll\0".encode_utf16().collect();
        let hmod = LoadLibraryW(dll_w.as_ptr());
        if hmod.is_null() {
            return false;
        }
        let ok =
            if let Some(p) = GetProcAddress(hmod, c"DnsFlushResolverCache".as_ptr().cast::<u8>()) {
                let f: DnsFlushResolverCacheFn = std::mem::transmute(p);
                f() != 0
            } else {
                false
            };
        FreeLibrary(hmod);
        ok
    }
}

unsafe fn apply_family_dns_v1(
    func: SetInterfaceDnsSettingsFn,
    if_guid: GUID,
    ns_w: &mut [u16],
    sl_w: &mut [u16],
    v6_bit: u64,
) -> u32 {
    let v1 = DnsInterfaceSettingsV1 {
        version: DNS_INTERFACE_SETTINGS_VERSION1,
        flags: v6_bit | DNS_SETTING_NAMESERVER | DNS_SETTING_SEARCHLIST,
        domain: std::ptr::null_mut(),
        name_server: ns_w.as_mut_ptr(),
        search_list: sl_w.as_mut_ptr(),
        registration_enabled: 0,
        register_adapter_name: 0,
        enable_llmnr: 0,
        query_adapter_name: 0,
        profile_name_server: std::ptr::null_mut(),
    };
    func(if_guid, (&raw const v1).cast())
}

unsafe fn apply_family_dns(
    func: SetInterfaceDnsSettingsFn,
    if_guid: GUID,
    ips: &[String],
    is_v6: bool,
    policy: &ProtectionPolicy,
) -> Result<Option<String>, u32> {
    let mut ns_w: Vec<u16> = format!("{}\0", ips.join(",")).encode_utf16().collect();
    let mut sl_w: Vec<u16> = vec![0u16];
    let v6_bit = if is_v6 { DNS_SETTING_IPV6 } else { 0 };

    // Plain DNS modes use VERSION1 directly so unconstrained lookups on the tunnel adapter
    // resolve immediately while WFP weight-13 blocks non-tunnel port 53/853 on physical NICs.
    if !matches!(policy.dns_mode, DnsLeakMode::DoH | DnsLeakMode::DoT) {
        let r1 = apply_family_dns_v1(func, if_guid, &mut ns_w, &mut sl_w, v6_bit);
        return if r1 == 0 { Ok(None) } else { Err(r1) };
    }

    // Encrypted DNS modes try VERSION3 with DoH/DoT properties (never setting
    // DNS_SETTING_DISABLE_UNCONSTRAINED_QUERIES on the tunnel adapter itself, which would
    // block normal host lookups through the tunnel when Domain/SearchList is empty).
    let mut tpl_w: Option<Vec<u16>> = policy
        .doh_template
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| format!("{s}\0").encode_utf16().collect());
    let mut dot_w: Option<Vec<u16>> = policy
        .dot_hostname
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| format!("{s}\0").encode_utf16().collect());

    let mut doh_cfg = DnsDohServerSettings {
        template: tpl_w
            .as_mut()
            .map_or(std::ptr::null_mut(), |v| v.as_mut_ptr()),
        flags: if tpl_w.is_some() {
            DNS_DOH_SERVER_SETTINGS_ENABLE
        } else {
            DNS_DOH_SERVER_SETTINGS_ENABLE_AUTO
        },
    };
    let mut dot_cfg = DnsDotServerSettings {
        hostname: dot_w
            .as_mut()
            .map_or(std::ptr::null_mut(), |v| v.as_mut_ptr()),
        flags: DNS_DOT_SERVER_SETTINGS_ENABLE,
        port: 853,
    };

    let mut prop = if policy.dns_mode == DnsLeakMode::DoH {
        Some(DnsServerProperty {
            version: 1,
            server_index: 0,
            prop_type: DNS_SERVER_PROPERTY_DOH,
            property: DnsServerPropertyUnion {
                doh_settings: &mut doh_cfg,
            },
        })
    } else if policy.dns_mode == DnsLeakMode::DoT && dot_w.is_some() {
        Some(DnsServerProperty {
            version: 1,
            server_index: 0,
            prop_type: DNS_SERVER_PROPERTY_DOT,
            property: DnsServerPropertyUnion {
                dot_settings: &mut dot_cfg,
            },
        })
    } else {
        None
    };

    let extra_enc_flag = match policy.dns_mode {
        DnsLeakMode::DoH => DNS_SETTING_DOH,
        DnsLeakMode::DoT if prop.is_some() => DNS_SETTING_DOT,
        _ => 0,
    };

    let v3 = DnsInterfaceSettingsV3 {
        version: DNS_INTERFACE_SETTINGS_VERSION3,
        flags: v6_bit | DNS_SETTING_NAMESERVER | DNS_SETTING_SEARCHLIST | extra_enc_flag,
        domain: std::ptr::null_mut(),
        name_server: ns_w.as_mut_ptr(),
        search_list: sl_w.as_mut_ptr(),
        registration_enabled: 0,
        register_adapter_name: 0,
        enable_llmnr: 0,
        query_adapter_name: 0,
        profile_name_server: std::ptr::null_mut(),
        disable_unconstrained_queries: 0,
        supplemental_search_list: std::ptr::null_mut(),
        c_server_properties: if prop.is_some() { 1 } else { 0 },
        server_properties: prop
            .as_mut()
            .map_or(std::ptr::null_mut(), |p| p as *mut DnsServerProperty),
        c_profile_server_properties: 0,
        profile_server_properties: std::ptr::null_mut(),
    };

    let r3 = func(if_guid, (&raw const v3).cast());
    if r3 == 0 {
        let note = match policy.dns_mode {
            DnsLeakMode::DoH => {
                Some("Windows 11 per-interface DoH configured on tunnel resolver.".to_string())
            }
            DnsLeakMode::DoT if prop.is_some() => {
                Some("Windows DoT flag applied on tunnel resolver.".to_string())
            }
            _ => None,
        };
        return Ok(note);
    }

    let r1 = apply_family_dns_v1(func, if_guid, &mut ns_w, &mut sl_w, v6_bit);
    if r1 != 0 {
        return Err(r1);
    }

    let note = match policy.dns_mode {
        DnsLeakMode::DoH | DnsLeakMode::DoT => Some(format!(
            "Native OS encrypted DNS flag returned Win32 {r3}; DNS queries remain encrypted inside the WireGuard tunnel to the configured resolver."
        )),
        _ => None,
    };
    Ok(note)
}

pub unsafe fn set_interface_dns_with_policy(
    luid: NET_LUID_LH,
    servers: &[IpAddr],
    policy: &ProtectionPolicy,
) -> Result<Option<String>, String> {
    if servers.is_empty() {
        return Ok(None);
    }
    let mut if_guid: GUID = std::mem::zeroed();
    let err = ConvertInterfaceLuidToGuid(&luid, &mut if_guid);
    if err != 0 {
        return Err(format!("ConvertInterfaceLuidToGuid failed: Win32 {err}"));
    }

    let dll_w: Vec<u16> = "iphlpapi.dll\0".encode_utf16().collect();
    let hmod = LoadLibraryW(dll_w.as_ptr());
    if hmod.is_null() {
        return Err("LoadLibraryW(iphlpapi.dll) failed".into());
    }
    let proc = GetProcAddress(hmod, c"SetInterfaceDnsSettings".as_ptr().cast::<u8>());
    let Some(p) = proc else {
        FreeLibrary(hmod);
        return Err("SetInterfaceDnsSettings not exported on this OS".into());
    };
    let func: SetInterfaceDnsSettingsFn = std::mem::transmute(p);

    let mut enc_note = None;
    let v4_list: Vec<String> = servers
        .iter()
        .filter(|ip| ip.is_ipv4())
        .map(ToString::to_string)
        .collect();
    if !v4_list.is_empty() {
        match apply_family_dns(func, if_guid, &v4_list, false, policy) {
            Ok(note) => enc_note = note,
            Err(r) => {
                FreeLibrary(hmod);
                return Err(format!("SetInterfaceDnsSettings(IPv4) failed: Win32 {r}"));
            }
        }
    }

    let v6_list: Vec<String> = servers
        .iter()
        .filter(|ip| ip.is_ipv6())
        .map(ToString::to_string)
        .collect();
    if !v6_list.is_empty() {
        let _ = apply_family_dns(func, if_guid, &v6_list, true, policy);
    }

    FreeLibrary(hmod);
    let _ = flush_dns_cache();
    Ok(enc_note)
}

pub struct InterfaceChangeWatcher {
    handle: HANDLE,
    _ctx: Box<WatcherCtx>,
}

struct WatcherCtx {
    tunnel_luid_val: u64,
    callback: Box<dyn Fn() + Send + Sync>,
}

unsafe extern "system" fn on_ip_interface_change(
    caller_context: *const c_void,
    row: *const MIB_IPINTERFACE_ROW,
    _notification_type: MIB_NOTIFICATION_TYPE,
) {
    if caller_context.is_null() || row.is_null() {
        return;
    }
    let ctx = &*(caller_context as *const WatcherCtx);
    let changed_luid = (*row).InterfaceLuid.Value;
    // Ignore events originating from our own WireGuard adapter.
    if changed_luid != 0 && changed_luid != ctx.tunnel_luid_val {
        (ctx.callback)();
    }
}

impl InterfaceChangeWatcher {
    pub fn start<F>(tunnel_luid_val: u64, on_change: F) -> Option<Self>
    where
        F: Fn() + Send + Sync + 'static,
    {
        let mut ctx = Box::new(WatcherCtx {
            tunnel_luid_val,
            callback: Box::new(on_change),
        });
        let ctx_ptr = (&mut *ctx) as *mut WatcherCtx as *const c_void;
        let mut handle: HANDLE = std::ptr::null_mut();
        let err = unsafe {
            NotifyIpInterfaceChange(
                AF_UNSPEC,
                Some(on_ip_interface_change),
                ctx_ptr,
                0,
                &mut handle,
            )
        };
        if err != 0 || handle.is_null() {
            return None;
        }
        Some(Self { handle, _ctx: ctx })
    }
}

impl Drop for InterfaceChangeWatcher {
    fn drop(&mut self) {
        unsafe {
            if !self.handle.is_null() {
                CancelMibChangeNotify2(self.handle);
                self.handle = std::ptr::null_mut();
            }
        }
    }
}
