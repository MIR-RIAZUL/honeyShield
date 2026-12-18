use std::ffi::c_void;
use std::net::IpAddr;
use std::thread;
use std::time::{Duration, Instant};

use honeyshield_core::CidrPrefix;
use windows_sys::core::GUID;
use windows_sys::Win32::Foundation::{FreeLibrary, ERROR_OBJECT_ALREADY_EXISTS, HANDLE};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    CancelMibChangeNotify2, ConvertInterfaceLuidToGuid, CreateIpForwardEntry2,
    CreateUnicastIpAddressEntry, GetIpInterfaceEntry, GetUnicastIpAddressEntry,
    InitializeIpForwardEntry, InitializeIpInterfaceEntry, InitializeUnicastIpAddressEntry,
    NotifyIpInterfaceChange, SetIpInterfaceEntry, MIB_IPFORWARD_ROW2, MIB_IPINTERFACE_ROW,
    MIB_NOTIFICATION_TYPE, MIB_UNICASTIPADDRESS_ROW,
};
use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;
use windows_sys::Win32::Networking::WinSock::{IpDadStatePreferred, AF_INET, AF_INET6, AF_UNSPEC};
use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};

#[repr(C)]
struct DnsInterfaceSettings {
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

const DNS_INTERFACE_SETTINGS_VERSION1: u32 = 1;
// Verified directly in Windows SDK netioapi.h (lines 3175-3177):
const DNS_SETTING_IPV6: u64 = 0x0001;
const DNS_SETTING_NAMESERVER: u64 = 0x0002;
const DNS_SETTING_SEARCHLIST: u64 = 0x0004;

type SetInterfaceDnsSettingsFn =
    unsafe extern "system" fn(interface: GUID, settings: *const DnsInterfaceSettings) -> u32;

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

pub unsafe fn set_interface_dns(luid: NET_LUID_LH, servers: &[IpAddr]) -> Result<(), String> {
    if servers.is_empty() {
        return Ok(());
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

    let v4_list: Vec<String> = servers
        .iter()
        .filter(|ip| ip.is_ipv4())
        .map(ToString::to_string)
        .collect();
    if !v4_list.is_empty() {
        let mut ns_w: Vec<u16> = format!("{}\0", v4_list.join(",")).encode_utf16().collect();
        let mut sl_w: Vec<u16> = vec![0u16];
        let settings = DnsInterfaceSettings {
            version: DNS_INTERFACE_SETTINGS_VERSION1,
            flags: DNS_SETTING_NAMESERVER | DNS_SETTING_SEARCHLIST,
            domain: std::ptr::null_mut(),
            name_server: ns_w.as_mut_ptr(),
            search_list: sl_w.as_mut_ptr(),
            registration_enabled: 0,
            register_adapter_name: 0,
            enable_llmnr: 0,
            query_adapter_name: 0,
            profile_name_server: std::ptr::null_mut(),
        };
        let r = func(if_guid, &settings);
        if r != 0 {
            FreeLibrary(hmod);
            return Err(format!("SetInterfaceDnsSettings(IPv4) failed: Win32 {r}"));
        }
    }

    let v6_list: Vec<String> = servers
        .iter()
        .filter(|ip| ip.is_ipv6())
        .map(ToString::to_string)
        .collect();
    if !v6_list.is_empty() {
        let mut ns_w: Vec<u16> = format!("{}\0", v6_list.join(",")).encode_utf16().collect();
        let mut sl_w: Vec<u16> = vec![0u16];
        let settings = DnsInterfaceSettings {
            version: DNS_INTERFACE_SETTINGS_VERSION1,
            flags: DNS_SETTING_IPV6 | DNS_SETTING_NAMESERVER | DNS_SETTING_SEARCHLIST,
            domain: std::ptr::null_mut(),
            name_server: ns_w.as_mut_ptr(),
            search_list: sl_w.as_mut_ptr(),
            registration_enabled: 0,
            register_adapter_name: 0,
            enable_llmnr: 0,
            query_adapter_name: 0,
            profile_name_server: std::ptr::null_mut(),
        };
        let _ = func(if_guid, &settings);
    }

    FreeLibrary(hmod);
    Ok(())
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
