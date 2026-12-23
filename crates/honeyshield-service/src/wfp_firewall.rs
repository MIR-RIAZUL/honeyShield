use std::net::IpAddr;

use honeyshield_core::CidrPrefix;
use honeyshield_shared::{
    Ipv6Mode, KillSwitchMode, ProtectionPolicy, SplitAppMode, SplitTunnelPolicy,
};
use windows_sys::core::GUID;
use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FwpmEngineClose0, FwpmFilterAdd0, FwpmFilterDeleteById0, FwpmFreeMemory0,
    FwpmGetAppIdFromFileName0, FwpmProviderAdd0, FwpmSubLayerAdd0, FwpmTransactionAbort0,
    FwpmTransactionBegin0, FwpmTransactionCommit0, FWPM_CONDITION_ALE_APP_ID,
    FWPM_CONDITION_IP_LOCAL_INTERFACE, FWPM_CONDITION_IP_LOCAL_PORT, FWPM_CONDITION_IP_PROTOCOL,
    FWPM_CONDITION_IP_REMOTE_ADDRESS, FWPM_CONDITION_IP_REMOTE_PORT, FWPM_FILTER0,
    FWPM_FILTER_CONDITION0, FWPM_FILTER_FLAG_PERSISTENT, FWPM_LAYER_ALE_AUTH_CONNECT_V4,
    FWPM_LAYER_ALE_AUTH_CONNECT_V6, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
    FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, FWPM_PROVIDER0, FWPM_PROVIDER_FLAG_PERSISTENT,
    FWPM_SUBLAYER0, FWPM_SUBLAYER_FLAG_PERSISTENT, FWP_ACTION_BLOCK, FWP_ACTION_PERMIT,
    FWP_BYTE_BLOB, FWP_BYTE_BLOB_TYPE, FWP_CONDITION_VALUE0, FWP_CONDITION_VALUE0_0,
    FWP_MATCH_EQUAL, FWP_UINT16, FWP_UINT32, FWP_UINT64, FWP_UINT8, FWP_V4_ADDR_AND_MASK,
    FWP_V4_ADDR_MASK, FWP_V6_ADDR_AND_MASK, FWP_V6_ADDR_MASK,
};

use crate::wfp_cleanup::{
    cleanup_honeyshield_wfp, enumerate_honeyshield_filter_ids, inspect_wfp_state,
    open_wfp_engine_raw, to_wstr, WfpCleanupReport, FWP_E_ALREADY_EXISTS,
    HONEYSHIELD_WFP_PROVIDER_GUID, HONEYSHIELD_WFP_SUBLAYER_GUID,
};

const IPPROTO_UDP: u8 = 17;
const IPPROTO_ICMPV6: u8 = 58;

struct OwnedEngine(HANDLE);
unsafe impl Send for OwnedEngine {}

impl Drop for OwnedEngine {
    fn drop(&mut self) {
        unsafe {
            if !self.0.is_null() {
                FwpmEngineClose0(self.0);
                self.0 = std::ptr::null_mut();
            }
        }
    }
}

/// Manages HoneyShield's unified WFP provider & sublayer (`HONEYSHIELD_WFP_SUBLAYER_GUID`),
/// coordinating standby Kill Switch (Dynamic or Persistent BFE Boot) alongside active tunnel rules.
pub struct WfpController {
    standby_dynamic_engine: Option<OwnedEngine>,
    active_mode: KillSwitchMode,
}

/// Dynamic permit/isolation guard tied strictly to an active or connecting tunnel session.
pub struct ActiveTunnelWfpGuard {
    _engine: OwnedEngine,
}

#[derive(Clone, Copy)]
struct V4Subnet {
    label: &'static str,
    addr: [u8; 4],
    mask: [u8; 4],
}

const LAN_V4_SUBNETS: &[V4Subnet] = &[
    V4Subnet {
        label: "Permit LAN 10/8",
        addr: [10, 0, 0, 0],
        mask: [255, 0, 0, 0],
    },
    V4Subnet {
        label: "Permit LAN 172.16/12",
        addr: [172, 16, 0, 0],
        mask: [255, 240, 0, 0],
    },
    V4Subnet {
        label: "Permit LAN 192.168/16",
        addr: [192, 168, 0, 0],
        mask: [255, 255, 0, 0],
    },
    V4Subnet {
        label: "Permit LinkLocal 169.254/16",
        addr: [169, 254, 0, 0],
        mask: [255, 255, 0, 0],
    },
    V4Subnet {
        label: "Permit Multicast 224/4",
        addr: [224, 0, 0, 0],
        mask: [240, 0, 0, 0],
    },
    V4Subnet {
        label: "Permit Broadcast",
        addr: [255, 255, 255, 255],
        mask: [255, 255, 255, 255],
    },
];

unsafe fn add_filter(
    engine: HANDLE,
    name: &str,
    layer: GUID,
    action_type: u32,
    weight_u8: u8,
    persistent: bool,
    conditions: &[FWPM_FILTER_CONDITION0],
) -> Result<u64, String> {
    let mut fname = to_wstr(name);
    let mut filter: FWPM_FILTER0 = std::mem::zeroed();
    filter.displayData.name = fname.as_mut_ptr();
    filter.layerKey = layer;
    filter.providerKey = &HONEYSHIELD_WFP_PROVIDER_GUID as *const GUID as *mut GUID;
    filter.subLayerKey = HONEYSHIELD_WFP_SUBLAYER_GUID;
    if persistent {
        filter.flags = FWPM_FILTER_FLAG_PERSISTENT;
    }
    filter.weight.r#type = FWP_UINT8;
    filter.weight.Anonymous.uint8 = weight_u8;
    filter.action.r#type = action_type;
    filter.numFilterConditions = conditions.len() as u32;
    if !conditions.is_empty() {
        filter.filterCondition = conditions.as_ptr() as *mut FWPM_FILTER_CONDITION0;
    }
    let mut filter_id: u64 = 0;
    let err = FwpmFilterAdd0(engine, &filter, std::ptr::null_mut(), &mut filter_id);
    if err != 0 {
        return Err(format!("FwpmFilterAdd0({name}) failed: 0x{err:08X}"));
    }
    Ok(filter_id)
}

/// Registers HoneyShield's persistent provider & sublayer containers idempotently on a
/// non-dynamic engine session so multiple dynamic sessions (`standby_dynamic_engine` and
/// `ActiveTunnelWfpGuard`) can manage their own filters in the exact same sublayer without
/// hitting `FWP_E_WRONG_SESSION` (`0x8032000C`). Empty sublayers impose zero packet filtering
/// and are removed cleanly by `cleanup_honeyshield_wfp()`.
unsafe fn ensure_persistent_provider_and_sublayer() -> Result<(), String> {
    let h = open_wfp_engine_raw("HoneyShield Provider Sublayer Init", false)
        .map_err(|e| format!("FwpmEngineOpen0(ProviderInit) failed: 0x{e:08X}"))?;
    let guard = OwnedEngine(h);

    let err = FwpmTransactionBegin0(guard.0, 0);
    if err != 0 {
        return Err(format!(
            "FwpmTransactionBegin0(ProviderInit) failed: 0x{err:08X}"
        ));
    }

    let res = (|| -> Result<(), String> {
        let mut prov_name = to_wstr("HoneyShield VPN");
        let mut provider: FWPM_PROVIDER0 = std::mem::zeroed();
        provider.providerKey = HONEYSHIELD_WFP_PROVIDER_GUID;
        provider.displayData.name = prov_name.as_mut_ptr();
        provider.flags = FWPM_PROVIDER_FLAG_PERSISTENT;
        let err = FwpmProviderAdd0(guard.0, &provider, std::ptr::null_mut());
        if err != 0 && err != FWP_E_ALREADY_EXISTS {
            return Err(format!("FwpmProviderAdd0 failed: 0x{err:08X}"));
        }

        let mut sub_name = to_wstr("HoneyShield Firewall Sublayer");
        let mut sublayer: FWPM_SUBLAYER0 = std::mem::zeroed();
        sublayer.subLayerKey = HONEYSHIELD_WFP_SUBLAYER_GUID;
        sublayer.displayData.name = sub_name.as_mut_ptr();
        sublayer.providerKey = &HONEYSHIELD_WFP_PROVIDER_GUID as *const GUID as *mut GUID;
        sublayer.flags = FWPM_SUBLAYER_FLAG_PERSISTENT;
        sublayer.weight = u16::MAX;
        let err = FwpmSubLayerAdd0(guard.0, &sublayer, std::ptr::null_mut());
        if err != 0 && err != FWP_E_ALREADY_EXISTS {
            return Err(format!("FwpmSubLayerAdd0 failed: 0x{err:08X}"));
        }
        Ok(())
    })();

    match res {
        Ok(()) => {
            let cerr = FwpmTransactionCommit0(guard.0);
            if cerr != 0 {
                return Err(format!(
                    "FwpmTransactionCommit0(ProviderInit) failed: 0x{cerr:08X}"
                ));
            }
            Ok(())
        }
        Err(e) => {
            FwpmTransactionAbort0(guard.0);
            Err(e)
        }
    }
}

unsafe fn remove_persistent_honeyshield_filters() -> Result<(), String> {
    let h = open_wfp_engine_raw("HoneyShield Persistent Filter Cleanup", false)
        .map_err(|e| format!("FwpmEngineOpen0(FilterCleanup) failed: 0x{e:08X}"))?;
    let guard = OwnedEngine(h);
    let err = FwpmTransactionBegin0(guard.0, 0);
    if err != 0 {
        return Err(format!(
            "FwpmTransactionBegin0(FilterCleanup) failed: 0x{err:08X}"
        ));
    }
    for id in enumerate_honeyshield_filter_ids(guard.0, true) {
        let _ = FwpmFilterDeleteById0(guard.0, id);
    }
    let cerr = FwpmTransactionCommit0(guard.0);
    if cerr != 0 {
        return Err(format!(
            "FwpmTransactionCommit0(FilterCleanup) failed: 0x{cerr:08X}"
        ));
    }
    Ok(())
}

fn cond_v4_cidr(addr: [u8; 4], mask: [u8; 4]) -> (FWP_V4_ADDR_AND_MASK, FWPM_FILTER_CONDITION0) {
    let net = FWP_V4_ADDR_AND_MASK {
        addr: u32::from_be_bytes(addr),
        mask: u32::from_be_bytes(mask),
    };
    let cond = FWPM_FILTER_CONDITION0 {
        fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
        matchType: FWP_MATCH_EQUAL,
        conditionValue: FWP_CONDITION_VALUE0 {
            r#type: FWP_V4_ADDR_MASK,
            Anonymous: FWP_CONDITION_VALUE0_0 {
                v4AddrMask: std::ptr::null_mut(),
            },
        },
    };
    (net, cond)
}

unsafe fn add_v4_bidirectional_subnet(
    engine: HANDLE,
    label: &str,
    addr: [u8; 4],
    mask: [u8; 4],
    weight: u8,
    persistent: bool,
) -> Result<(), String> {
    let (mut net, mut cond) = cond_v4_cidr(addr, mask);
    cond.conditionValue.Anonymous.v4AddrMask = &mut net;
    for (suffix, layer) in [
        ("out", FWPM_LAYER_ALE_AUTH_CONNECT_V4),
        ("in", FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4),
    ] {
        add_filter(
            engine,
            &format!("{label} {suffix}"),
            layer,
            FWP_ACTION_PERMIT,
            weight,
            persistent,
            &[cond],
        )?;
    }
    Ok(())
}

unsafe fn add_v6_bidirectional_subnet(
    engine: HANDLE,
    label: &str,
    addr: [u8; 16],
    prefix_len: u8,
    weight: u8,
    persistent: bool,
) -> Result<(), String> {
    let mut net = FWP_V6_ADDR_AND_MASK {
        addr,
        prefixLength: prefix_len,
    };
    let cond = FWPM_FILTER_CONDITION0 {
        fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
        matchType: FWP_MATCH_EQUAL,
        conditionValue: FWP_CONDITION_VALUE0 {
            r#type: FWP_V6_ADDR_MASK,
            Anonymous: FWP_CONDITION_VALUE0_0 {
                v6AddrMask: &mut net,
            },
        },
    };
    for (suffix, layer) in [
        ("out", FWPM_LAYER_ALE_AUTH_CONNECT_V6),
        ("in", FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6),
    ] {
        add_filter(
            engine,
            &format!("{label} {suffix}"),
            layer,
            FWP_ACTION_PERMIT,
            weight,
            persistent,
            &[cond],
        )?;
    }
    Ok(())
}

fn cond_u8(field_key: GUID, val: u8) -> FWPM_FILTER_CONDITION0 {
    FWPM_FILTER_CONDITION0 {
        fieldKey: field_key,
        matchType: FWP_MATCH_EQUAL,
        conditionValue: FWP_CONDITION_VALUE0 {
            r#type: FWP_UINT8,
            Anonymous: FWP_CONDITION_VALUE0_0 { uint8: val },
        },
    }
}

fn cond_u16(field_key: GUID, val: u16) -> FWPM_FILTER_CONDITION0 {
    FWPM_FILTER_CONDITION0 {
        fieldKey: field_key,
        matchType: FWP_MATCH_EQUAL,
        conditionValue: FWP_CONDITION_VALUE0 {
            r#type: FWP_UINT16,
            Anonymous: FWP_CONDITION_VALUE0_0 { uint16: val },
        },
    }
}

unsafe fn add_loopback_and_service_rules(engine: HANDLE, persistent: bool) -> Result<(), String> {
    // Weight 15: Loopback IPv4 & IPv6 + HoneyShieldService executable
    add_v4_bidirectional_subnet(
        engine,
        "Permit Loopback v4",
        [127, 0, 0, 0],
        [255, 0, 0, 0],
        15,
        persistent,
    )?;
    let mut loopback_v6 = [0u8; 16];
    loopback_v6[15] = 1;
    add_v6_bidirectional_subnet(
        engine,
        "Permit Loopback v6",
        loopback_v6,
        128,
        15,
        persistent,
    )?;

    if let Ok(exe_path) = std::env::current_exe() {
        if let Some(exe_str) = exe_path.to_str() {
            let wpath = to_wstr(exe_str);
            let mut app_id: *mut FWP_BYTE_BLOB = std::ptr::null_mut();
            if FwpmGetAppIdFromFileName0(wpath.as_ptr(), &mut app_id) == 0 && !app_id.is_null() {
                let cond_app = FWPM_FILTER_CONDITION0 {
                    fieldKey: FWPM_CONDITION_ALE_APP_ID,
                    matchType: FWP_MATCH_EQUAL,
                    conditionValue: FWP_CONDITION_VALUE0 {
                        r#type: FWP_BYTE_BLOB_TYPE,
                        Anonymous: FWP_CONDITION_VALUE0_0 { byteBlob: app_id },
                    },
                };
                for (name, layer) in [
                    ("Permit service exe v4 out", FWPM_LAYER_ALE_AUTH_CONNECT_V4),
                    (
                        "Permit service exe v4 in",
                        FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
                    ),
                    ("Permit service exe v6 out", FWPM_LAYER_ALE_AUTH_CONNECT_V6),
                    (
                        "Permit service exe v6 in",
                        FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
                    ),
                ] {
                    add_filter(
                        engine,
                        name,
                        layer,
                        FWP_ACTION_PERMIT,
                        15,
                        persistent,
                        &[cond_app],
                    )?;
                }
                FwpmFreeMemory0(
                    &mut app_id as *mut *mut FWP_BYTE_BLOB as *mut *mut std::ffi::c_void,
                );
            }
        }
    }
    Ok(())
}

unsafe fn add_dhcp_rules(engine: HANDLE, persistent: bool) -> Result<(), String> {
    // Weight 14: Allow DHCPv4 (UDP 68->67) and DHCPv6 (UDP 546->547) so physical NICs recover after Wi-Fi switch
    let dhcp4_out = [
        cond_u8(FWPM_CONDITION_IP_PROTOCOL, IPPROTO_UDP),
        cond_u16(FWPM_CONDITION_IP_LOCAL_PORT, 68),
        cond_u16(FWPM_CONDITION_IP_REMOTE_PORT, 67),
    ];
    add_filter(
        engine,
        "Permit DHCPv4 out",
        FWPM_LAYER_ALE_AUTH_CONNECT_V4,
        FWP_ACTION_PERMIT,
        14,
        persistent,
        &dhcp4_out,
    )?;
    add_filter(
        engine,
        "Permit DHCPv4 in",
        FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
        FWP_ACTION_PERMIT,
        14,
        persistent,
        &dhcp4_out,
    )?;

    let dhcp6_out = [
        cond_u8(FWPM_CONDITION_IP_PROTOCOL, IPPROTO_UDP),
        cond_u16(FWPM_CONDITION_IP_LOCAL_PORT, 546),
        cond_u16(FWPM_CONDITION_IP_REMOTE_PORT, 547),
    ];
    add_filter(
        engine,
        "Permit DHCPv6 out",
        FWPM_LAYER_ALE_AUTH_CONNECT_V6,
        FWP_ACTION_PERMIT,
        14,
        persistent,
        &dhcp6_out,
    )?;
    add_filter(
        engine,
        "Permit DHCPv6 in",
        FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
        FWP_ACTION_PERMIT,
        14,
        persistent,
        &dhcp6_out,
    )?;

    // Link-local NDP only (never global IPv6 2000::/3)
    let mut fe80 = [0u8; 16];
    fe80[0] = 0xFE;
    fe80[1] = 0x80;
    let mut net_fe80 = FWP_V6_ADDR_AND_MASK {
        addr: fe80,
        prefixLength: 10,
    };
    let ndp_conds = [
        cond_u8(FWPM_CONDITION_IP_PROTOCOL, IPPROTO_ICMPV6),
        FWPM_FILTER_CONDITION0 {
            fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
            matchType: FWP_MATCH_EQUAL,
            conditionValue: FWP_CONDITION_VALUE0 {
                r#type: FWP_V6_ADDR_MASK,
                Anonymous: FWP_CONDITION_VALUE0_0 {
                    v6AddrMask: &mut net_fe80,
                },
            },
        },
    ];
    add_filter(
        engine,
        "Permit NDP fe80 out",
        FWPM_LAYER_ALE_AUTH_CONNECT_V6,
        FWP_ACTION_PERMIT,
        14,
        persistent,
        &ndp_conds,
    )?;
    Ok(())
}

unsafe fn add_non_tunnel_dns_and_lan_rules(
    engine: HANDLE,
    allow_lan: bool,
    block_all_v6: bool,
    persistent: bool,
) -> Result<(), String> {
    // Weight 13: Block non-tunnel DNS (port 53) & DoT (port 853) — strictly overrides LAN permit (weight 12).
    for port in [53u16, 853u16] {
        let cond = cond_u16(FWPM_CONDITION_IP_REMOTE_PORT, port);
        add_filter(
            engine,
            &format!("Block non-tunnel port {port} v4"),
            FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            FWP_ACTION_BLOCK,
            13,
            persistent,
            &[cond],
        )?;
        add_filter(
            engine,
            &format!("Block non-tunnel port {port} v6"),
            FWPM_LAYER_ALE_AUTH_CONNECT_V6,
            FWP_ACTION_BLOCK,
            13,
            persistent,
            &[cond],
        )?;
    }

    if allow_lan {
        for sub in LAN_V4_SUBNETS {
            add_v4_bidirectional_subnet(engine, sub.label, sub.addr, sub.mask, 12, persistent)?;
        }
        if !block_all_v6 {
            let mut fc00 = [0u8; 16];
            fc00[0] = 0xFC;
            add_v6_bidirectional_subnet(engine, "Permit LAN ULA v6", fc00, 7, 12, persistent)?;
            let mut fe80 = [0u8; 16];
            fe80[0] = 0xFE;
            fe80[1] = 0x80;
            add_v6_bidirectional_subnet(
                engine,
                "Permit LAN LinkLocal v6",
                fe80,
                10,
                12,
                persistent,
            )?;
        }
    }
    Ok(())
}

unsafe fn add_block_all_rules(
    engine: HANDLE,
    block_v4: bool,
    block_v6: bool,
    persistent: bool,
) -> Result<(), String> {
    if block_v4 {
        for (name, layer) in [
            ("Block non-tunnel v4 out", FWPM_LAYER_ALE_AUTH_CONNECT_V4),
            ("Block non-tunnel v4 in", FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4),
        ] {
            add_filter(engine, name, layer, FWP_ACTION_BLOCK, 0, persistent, &[])?;
        }
    }
    if block_v6 {
        for (name, layer) in [
            ("Block non-tunnel v6 out", FWPM_LAYER_ALE_AUTH_CONNECT_V6),
            ("Block non-tunnel v6 in", FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6),
        ] {
            add_filter(engine, name, layer, FWP_ACTION_BLOCK, 0, persistent, &[])?;
        }
    }
    Ok(())
}

/// Arguments needed to configure dynamic kernel WFP tunnel & split-tunnel filters cleanly.
pub struct TunnelWfpConfig<'a> {
    pub tunnel_luid: u64,
    pub peer_endpoints: &'a [std::net::SocketAddr],
    pub full_tunnel_v4: bool,
    pub tunnel_allows_ipv6: bool,
    pub policy: &'a ProtectionPolicy,
    pub split_policy: &'a SplitTunnelPolicy,
    pub direct_split_cidrs: &'a [CidrPrefix],
}

impl WfpController {
    pub fn new() -> Self {
        Self {
            standby_dynamic_engine: None,
            active_mode: KillSwitchMode::Off,
        }
    }

    /// Reconciles standby kill-switch filters atomically based on `ProtectionPolicy`.
    pub fn apply_standby_policy(&mut self, policy: &ProtectionPolicy) -> Result<(), String> {
        let block_all_v6 = policy.ipv6_mode == Ipv6Mode::BlockAll;
        match policy.kill_switch {
            KillSwitchMode::Off => {
                self.standby_dynamic_engine = None;
                cleanup_honeyshield_wfp()?;
                self.active_mode = KillSwitchMode::Off;
                Ok(())
            }
            KillSwitchMode::Dynamic => {
                unsafe { ensure_persistent_provider_and_sublayer()? };
                if self.active_mode == KillSwitchMode::StrictBoot {
                    unsafe { remove_persistent_honeyshield_filters()? };
                }
                self.standby_dynamic_engine = None;
                let h = unsafe { open_wfp_engine_raw("HoneyShield Dynamic KillSwitch", true) }
                    .map_err(|e| format!("FwpmEngineOpen0(Dynamic) failed: 0x{e:08X}"))?;
                let guard = OwnedEngine(h);
                unsafe {
                    let err = FwpmTransactionBegin0(guard.0, 0);
                    if err != 0 {
                        return Err(format!("FwpmTransactionBegin0 failed: 0x{err:08X}"));
                    }
                    let res = (|| -> Result<(), String> {
                        add_loopback_and_service_rules(guard.0, false)?;
                        add_dhcp_rules(guard.0, false)?;
                        add_non_tunnel_dns_and_lan_rules(
                            guard.0,
                            policy.allow_lan,
                            block_all_v6,
                            false,
                        )?;
                        add_block_all_rules(guard.0, true, true, false)?;
                        Ok(())
                    })();
                    match res {
                        Ok(()) => {
                            let cerr = FwpmTransactionCommit0(guard.0);
                            if cerr != 0 {
                                return Err(format!("FwpmTransactionCommit0 failed: 0x{cerr:08X}"));
                            }
                        }
                        Err(e) => {
                            FwpmTransactionAbort0(guard.0);
                            return Err(e);
                        }
                    }
                }
                self.standby_dynamic_engine = Some(guard);
                self.active_mode = KillSwitchMode::Dynamic;
                Ok(())
            }
            KillSwitchMode::StrictBoot => {
                self.standby_dynamic_engine = None;
                unsafe { ensure_persistent_provider_and_sublayer()? };
                let h = unsafe { open_wfp_engine_raw("HoneyShield Persistent KillSwitch", false) }
                    .map_err(|e| format!("FwpmEngineOpen0(StrictBoot) failed: 0x{e:08X}"))?;
                let guard = OwnedEngine(h);
                unsafe {
                    let err = FwpmTransactionBegin0(guard.0, 0);
                    if err != 0 {
                        return Err(format!("FwpmTransactionBegin0 failed: 0x{err:08X}"));
                    }
                    let res = (|| -> Result<(), String> {
                        for id in enumerate_honeyshield_filter_ids(guard.0, true) {
                            let _ = FwpmFilterDeleteById0(guard.0, id);
                        }
                        add_loopback_and_service_rules(guard.0, true)?;
                        add_dhcp_rules(guard.0, true)?;
                        add_non_tunnel_dns_and_lan_rules(
                            guard.0,
                            policy.allow_lan,
                            block_all_v6,
                            true,
                        )?;
                        add_block_all_rules(guard.0, true, true, true)?;
                        Ok(())
                    })();
                    match res {
                        Ok(()) => {
                            let cerr = FwpmTransactionCommit0(guard.0);
                            if cerr != 0 {
                                return Err(format!("FwpmTransactionCommit0 failed: 0x{cerr:08X}"));
                            }
                        }
                        Err(e) => {
                            FwpmTransactionAbort0(guard.0);
                            return Err(e);
                        }
                    }
                }
                self.active_mode = KillSwitchMode::StrictBoot;
                Ok(())
            }
        }
    }

    /// Arms dynamic tunnel permit rules (and isolation/split rules for active tunnel session).
    pub fn activate_tunnel(
        &self,
        cfg: TunnelWfpConfig<'_>,
    ) -> Result<ActiveTunnelWfpGuard, String> {
        let tunnel_luid = cfg.tunnel_luid;
        let peer_endpoints = cfg.peer_endpoints;
        let full_tunnel_v4 = cfg.full_tunnel_v4;
        let tunnel_allows_ipv6 = cfg.tunnel_allows_ipv6;
        let policy = cfg.policy;
        let split_policy = cfg.split_policy;
        let direct_split_cidrs = cfg.direct_split_cidrs;
        if self.active_mode == KillSwitchMode::Off {
            unsafe { ensure_persistent_provider_and_sublayer()? };
        }
        let h = unsafe { open_wfp_engine_raw("HoneyShield Active Tunnel WFP", true) }
            .map_err(|e| format!("FwpmEngineOpen0(Tunnel) failed: 0x{e:08X}"))?;
        let guard = OwnedEngine(h);

        unsafe {
            let err = FwpmTransactionBegin0(guard.0, 0);
            if err != 0 {
                return Err(format!("FwpmTransactionBegin0 failed: 0x{err:08X}"));
            }
            let res = (|| -> Result<(), String> {
                if self.active_mode == KillSwitchMode::Off {
                    add_loopback_and_service_rules(guard.0, false)?;
                    add_dhcp_rules(guard.0, false)?;
                    let block_v6 = !tunnel_allows_ipv6 || policy.ipv6_mode == Ipv6Mode::BlockAll;
                    add_non_tunnel_dns_and_lan_rules(guard.0, policy.allow_lan, block_v6, false)?;
                    add_block_all_rules(guard.0, full_tunnel_v4, block_v6, false)?;
                }

                // Weight 14: Permit active WireGuard peer UDP endpoint(s) (IPv4 & IPv6)
                for sa in peer_endpoints {
                    match sa.ip() {
                        IpAddr::V4(v4) => {
                            let conds = [
                                cond_u8(FWPM_CONDITION_IP_PROTOCOL, IPPROTO_UDP),
                                FWPM_FILTER_CONDITION0 {
                                    fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
                                    matchType: FWP_MATCH_EQUAL,
                                    conditionValue: FWP_CONDITION_VALUE0 {
                                        r#type: FWP_UINT32,
                                        Anonymous: FWP_CONDITION_VALUE0_0 {
                                            uint32: u32::from_be_bytes(v4.octets()),
                                        },
                                    },
                                },
                                cond_u16(FWPM_CONDITION_IP_REMOTE_PORT, sa.port()),
                            ];
                            for (pname, layer) in [
                                (
                                    "Permit WireGuard peer UDP v4 out",
                                    FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                                ),
                                (
                                    "Permit WireGuard peer UDP v4 in",
                                    FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
                                ),
                            ] {
                                add_filter(
                                    guard.0,
                                    pname,
                                    layer,
                                    FWP_ACTION_PERMIT,
                                    14,
                                    false,
                                    &conds,
                                )?;
                            }
                        }
                        IpAddr::V6(v6) => {
                            let mut net = FWP_V6_ADDR_AND_MASK {
                                addr: v6.octets(),
                                prefixLength: 128,
                            };
                            let conds = [
                                cond_u8(FWPM_CONDITION_IP_PROTOCOL, IPPROTO_UDP),
                                FWPM_FILTER_CONDITION0 {
                                    fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
                                    matchType: FWP_MATCH_EQUAL,
                                    conditionValue: FWP_CONDITION_VALUE0 {
                                        r#type: FWP_V6_ADDR_MASK,
                                        Anonymous: FWP_CONDITION_VALUE0_0 {
                                            v6AddrMask: &mut net,
                                        },
                                    },
                                },
                                cond_u16(FWPM_CONDITION_IP_REMOTE_PORT, sa.port()),
                            ];
                            for (pname, layer) in [
                                (
                                    "Permit WireGuard peer UDP v6 out",
                                    FWPM_LAYER_ALE_AUTH_CONNECT_V6,
                                ),
                                (
                                    "Permit WireGuard peer UDP v6 in",
                                    FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
                                ),
                            ] {
                                add_filter(
                                    guard.0,
                                    pname,
                                    layer,
                                    FWP_ACTION_PERMIT,
                                    14,
                                    false,
                                    &conds,
                                )?;
                            }
                        }
                    }
                }

                // Weight 14: Permit tunnel interface traffic
                let mut luid_val = tunnel_luid;
                let cond_tun = FWPM_FILTER_CONDITION0 {
                    fieldKey: FWPM_CONDITION_IP_LOCAL_INTERFACE,
                    matchType: FWP_MATCH_EQUAL,
                    conditionValue: FWP_CONDITION_VALUE0 {
                        r#type: FWP_UINT64,
                        Anonymous: FWP_CONDITION_VALUE0_0 {
                            uint64: &mut luid_val,
                        },
                    },
                };
                for (name, layer) in [
                    ("Permit TUN v4 out", FWPM_LAYER_ALE_AUTH_CONNECT_V4),
                    ("Permit TUN v4 in", FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4),
                ] {
                    add_filter(
                        guard.0,
                        name,
                        layer,
                        FWP_ACTION_PERMIT,
                        14,
                        false,
                        &[cond_tun],
                    )?;
                }
                if tunnel_allows_ipv6 && policy.ipv6_mode != Ipv6Mode::BlockAll {
                    for (name, layer) in [
                        ("Permit TUN v6 out", FWPM_LAYER_ALE_AUTH_CONNECT_V6),
                        ("Permit TUN v6 in", FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6),
                    ] {
                        add_filter(
                            guard.0,
                            name,
                            layer,
                            FWP_ACTION_PERMIT,
                            14,
                            false,
                            &[cond_tun],
                        )?;
                    }
                }

                // Weight 12: Permit explicit Direct split-route CIDRs when tunnel up & bypass permitted
                let allow_split_direct = split_policy.enabled
                    && policy.kill_switch != KillSwitchMode::StrictBoot
                    && (policy.kill_switch == KillSwitchMode::Off
                        || split_policy.allow_bypass_under_kill_switch);
                if allow_split_direct {
                    for cidr in direct_split_cidrs {
                        match cidr.addr {
                            IpAddr::V4(v4) => {
                                let mask = if cidr.prefix_len == 0 {
                                    [0u8; 4]
                                } else {
                                    (!0u32 << (32 - u32::from(cidr.prefix_len))).to_be_bytes()
                                };
                                add_v4_bidirectional_subnet(
                                    guard.0,
                                    "Permit split direct v4",
                                    v4.octets(),
                                    mask,
                                    12,
                                    false,
                                )?;
                            }
                            IpAddr::V6(v6) if policy.ipv6_mode != Ipv6Mode::BlockAll => {
                                add_v6_bidirectional_subnet(
                                    guard.0,
                                    "Permit split direct v6",
                                    v6.octets(),
                                    cidr.prefix_len,
                                    12,
                                    false,
                                )?;
                            }
                            IpAddr::V6(_) => {}
                        }
                    }
                }

                // Weight 13: Per-app VPN-Only Lock (`IncludeApps` mode) via ALE_APP_ID.
                // Weight 15 (Loopback) and Weight 14 (Permit TUN) override Weight 13, so locked apps
                // work cleanly through the HoneyShield tunnel while being blocked on all physical NICs
                // (even overriding Weight 12 LAN / Direct split-route permits).
                if split_policy.enabled && split_policy.app_mode == SplitAppMode::IncludeApps {
                    for rule in split_policy.app_rules.iter().filter(|a| a.enabled) {
                        let trimmed_path = rule.exe_path.trim();
                        let wpath = to_wstr(trimmed_path);
                        let mut app_id: *mut FWP_BYTE_BLOB = std::ptr::null_mut();
                        let app_rc = FwpmGetAppIdFromFileName0(wpath.as_ptr(), &mut app_id);
                        if app_rc == 0 && !app_id.is_null() {
                            let cond_app = FWPM_FILTER_CONDITION0 {
                                fieldKey: FWPM_CONDITION_ALE_APP_ID,
                                matchType: FWP_MATCH_EQUAL,
                                conditionValue: FWP_CONDITION_VALUE0 {
                                    r#type: FWP_BYTE_BLOB_TYPE,
                                    Anonymous: FWP_CONDITION_VALUE0_0 { byteBlob: app_id },
                                },
                            };
                            for (name, layer) in [
                                (
                                    "Block VPN-only app off-tunnel v4 out",
                                    FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                                ),
                                (
                                    "Block VPN-only app off-tunnel v4 in",
                                    FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
                                ),
                                (
                                    "Block VPN-only app off-tunnel v6 out",
                                    FWPM_LAYER_ALE_AUTH_CONNECT_V6,
                                ),
                                (
                                    "Block VPN-only app off-tunnel v6 in",
                                    FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
                                ),
                            ] {
                                add_filter(
                                    guard.0,
                                    name,
                                    layer,
                                    FWP_ACTION_BLOCK,
                                    13,
                                    false,
                                    &[cond_app],
                                )?;
                            }
                            FwpmFreeMemory0(
                                &mut app_id as *mut *mut FWP_BYTE_BLOB
                                    as *mut *mut std::ffi::c_void,
                            );
                        } else {
                            crate::wireguard_nt::push_service_log(
                                "WARN",
                                format!(
                                    "FwpmGetAppIdFromFileName0 failed for '{}' (0x{:08X}); app-lock skipped.",
                                    trimmed_path, app_rc
                                ),
                            );
                        }
                    }
                }

                Ok(())
            })();

            match res {
                Ok(()) => {
                    let cerr = FwpmTransactionCommit0(guard.0);
                    if cerr != 0 {
                        return Err(format!("FwpmTransactionCommit0 failed: 0x{cerr:08X}"));
                    }
                }
                Err(e) => {
                    FwpmTransactionAbort0(guard.0);
                    return Err(e);
                }
            }
        }

        Ok(ActiveTunnelWfpGuard { _engine: guard })
    }

    pub fn disarm_all(&mut self) -> Result<WfpCleanupReport, String> {
        let (_, before_count) = if self.standby_dynamic_engine.is_some() {
            inspect_wfp_state()
        } else {
            (true, 0)
        };
        self.standby_dynamic_engine = None;
        self.active_mode = KillSwitchMode::Off;
        let mut rep = cleanup_honeyshield_wfp()?;
        if rep.filters_removed < before_count {
            rep.filters_removed = before_count;
        }
        Ok(rep)
    }
}
