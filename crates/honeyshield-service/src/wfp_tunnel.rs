use std::net::IpAddr;

use windows_sys::core::GUID;
use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FwpmEngineClose0, FwpmEngineOpen0, FwpmFilterAdd0, FwpmFreeMemory0, FwpmGetAppIdFromFileName0,
    FwpmProviderAdd0, FwpmSubLayerAdd0, FwpmTransactionAbort0, FwpmTransactionBegin0,
    FwpmTransactionCommit0, FWPM_CONDITION_ALE_APP_ID, FWPM_CONDITION_IP_LOCAL_INTERFACE,
    FWPM_CONDITION_IP_REMOTE_ADDRESS, FWPM_CONDITION_IP_REMOTE_PORT, FWPM_FILTER0,
    FWPM_FILTER_CONDITION0, FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_CONNECT_V6,
    FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, FWPM_PROVIDER0,
    FWPM_SESSION0, FWPM_SESSION_FLAG_DYNAMIC, FWPM_SUBLAYER0, FWP_ACTION_BLOCK, FWP_ACTION_PERMIT,
    FWP_BYTE_BLOB, FWP_BYTE_BLOB_TYPE, FWP_CONDITION_VALUE0, FWP_MATCH_EQUAL, FWP_UINT16,
    FWP_UINT32, FWP_UINT64, FWP_UINT8, FWP_V4_ADDR_AND_MASK, FWP_V4_ADDR_MASK,
};
use windows_sys::Win32::System::Com::CoCreateGuid;
use windows_sys::Win32::System::Rpc::RPC_C_AUTHN_WINNT;
use windows_sys::Win32::System::Threading::INFINITE;

/// Dynamic WFP session tied strictly to the active tunnel handle.
/// Automatically torn down by the Windows kernel (BFE) on disconnect or process termination.
pub struct DynamicTunnelWfp {
    handle: HANDLE,
    provider_key: GUID,
    sublayer_key: GUID,
}

unsafe impl Send for DynamicTunnelWfp {}
unsafe impl Sync for DynamicTunnelWfp {}

fn to_wstr(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn new_guid() -> Result<GUID, String> {
    let mut g: GUID = unsafe { std::mem::zeroed() };
    let hr = unsafe { CoCreateGuid(&mut g) };
    if hr != 0 {
        return Err(format!("CoCreateGuid failed: 0x{hr:08X}"));
    }
    Ok(g)
}

impl DynamicTunnelWfp {
    pub fn activate(
        tunnel_luid: u64,
        peer_endpoint: Option<(IpAddr, u16)>,
        restrict_all_non_tunnel: bool,
    ) -> Result<Self, String> {
        unsafe {
            let mut session_name = to_wstr("HoneyShield Tunnel WFP");
            let mut session_desc = to_wstr("Dynamic tunnel isolation filters");
            let mut session: FWPM_SESSION0 = std::mem::zeroed();
            session.displayData.name = session_name.as_mut_ptr();
            session.displayData.description = session_desc.as_mut_ptr();
            session.flags = FWPM_SESSION_FLAG_DYNAMIC;
            session.txnWaitTimeoutInMSec = INFINITE;

            let mut handle: HANDLE = std::ptr::null_mut();
            let err = FwpmEngineOpen0(
                std::ptr::null(),
                RPC_C_AUTHN_WINNT,
                std::ptr::null(),
                &session,
                &mut handle,
            );
            if err != 0 {
                return Err(format!("FwpmEngineOpen0 failed: 0x{err:08X}"));
            }

            let provider_key = new_guid()?;
            let sublayer_key = new_guid()?;

            let guard = Self {
                handle,
                provider_key,
                sublayer_key,
            };

            let err = FwpmTransactionBegin0(guard.handle, 0);
            if err != 0 {
                return Err(format!("FwpmTransactionBegin0 failed: 0x{err:08X}"));
            }

            let res = (|| -> Result<(), String> {
                let mut prov_name = to_wstr("HoneyShield VPN");
                let mut provider: FWPM_PROVIDER0 = std::mem::zeroed();
                provider.providerKey = guard.provider_key;
                provider.displayData.name = prov_name.as_mut_ptr();
                let err = FwpmProviderAdd0(guard.handle, &provider, std::ptr::null_mut());
                if err != 0 {
                    return Err(format!("FwpmProviderAdd0 failed: 0x{err:08X}"));
                }

                let mut sub_name = to_wstr("HoneyShield Tunnel Sublayer");
                let mut sublayer: FWPM_SUBLAYER0 = std::mem::zeroed();
                sublayer.subLayerKey = guard.sublayer_key;
                sublayer.displayData.name = sub_name.as_mut_ptr();
                sublayer.providerKey = &guard.provider_key as *const GUID as *mut GUID;
                sublayer.weight = u16::MAX;
                let err = FwpmSubLayerAdd0(guard.handle, &sublayer, std::ptr::null_mut());
                if err != 0 {
                    return Err(format!("FwpmSubLayerAdd0 failed: 0x{err:08X}"));
                }

                // Permit service executable (WireGuard socket owner)
                if let Ok(exe_path) = std::env::current_exe() {
                    if let Some(exe_str) = exe_path.to_str() {
                        let wpath = to_wstr(exe_str);
                        let mut app_id: *mut FWP_BYTE_BLOB = std::ptr::null_mut();
                        if FwpmGetAppIdFromFileName0(wpath.as_ptr(), &mut app_id) == 0
                            && !app_id.is_null()
                        {
                            let cond_app = FWPM_FILTER_CONDITION0 {
                                fieldKey: FWPM_CONDITION_ALE_APP_ID,
                                matchType: FWP_MATCH_EQUAL,
                                conditionValue: FWP_CONDITION_VALUE0 {
                                    r#type: FWP_BYTE_BLOB_TYPE,
                                    Anonymous: std::mem::transmute_copy(&app_id),
                                },
                            };
                            let _ = guard.add_filter(
                                "Permit service exe v4 out",
                                FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                                FWP_ACTION_PERMIT,
                                15,
                                &[cond_app],
                            );
                            let _ = guard.add_filter(
                                "Permit service exe v4 in",
                                FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
                                FWP_ACTION_PERMIT,
                                15,
                                &[cond_app],
                            );
                            FwpmFreeMemory0(
                                &mut app_id as *mut *mut FWP_BYTE_BLOB
                                    as *mut *mut std::ffi::c_void,
                            );
                        }
                    }
                }

                if !restrict_all_non_tunnel {
                    return Ok(());
                }

                // Permit IPv4 loopback
                let mut loopback_v4 = FWP_V4_ADDR_AND_MASK {
                    addr: u32::from_be_bytes([127, 0, 0, 0]),
                    mask: u32::from_be_bytes([255, 0, 0, 0]),
                };
                let cond_loop_v4 = FWPM_FILTER_CONDITION0 {
                    fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
                    matchType: FWP_MATCH_EQUAL,
                    conditionValue: FWP_CONDITION_VALUE0 {
                        r#type: FWP_V4_ADDR_MASK,
                        Anonymous: std::mem::transmute_copy(
                            &(&mut loopback_v4 as *mut FWP_V4_ADDR_AND_MASK),
                        ),
                    },
                };
                guard.add_filter(
                    "Permit loopback v4 out",
                    FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                    FWP_ACTION_PERMIT,
                    13,
                    &[cond_loop_v4],
                )?;
                guard.add_filter(
                    "Permit loopback v4 in",
                    FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
                    FWP_ACTION_PERMIT,
                    13,
                    &[cond_loop_v4],
                )?;

                // Permit WireGuard peer endpoint UDP
                if let Some((IpAddr::V4(v4), port)) = peer_endpoint {
                    let ip_u32 = u32::from_be_bytes(v4.octets());
                    let conds = [
                        FWPM_FILTER_CONDITION0 {
                            fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
                            matchType: FWP_MATCH_EQUAL,
                            conditionValue: FWP_CONDITION_VALUE0 {
                                r#type: FWP_UINT32,
                                Anonymous: std::mem::transmute_copy(&(ip_u32 as usize)),
                            },
                        },
                        FWPM_FILTER_CONDITION0 {
                            fieldKey: FWPM_CONDITION_IP_REMOTE_PORT,
                            matchType: FWP_MATCH_EQUAL,
                            conditionValue: FWP_CONDITION_VALUE0 {
                                r#type: FWP_UINT16,
                                Anonymous: std::mem::transmute_copy(&(port as usize)),
                            },
                        },
                    ];
                    guard.add_filter(
                        "Permit WireGuard peer UDP",
                        FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                        FWP_ACTION_PERMIT,
                        14,
                        &conds,
                    )?;
                }

                // Permit tunnel interface LUID
                let mut luid_val = tunnel_luid;
                let cond_tun = FWPM_FILTER_CONDITION0 {
                    fieldKey: FWPM_CONDITION_IP_LOCAL_INTERFACE,
                    matchType: FWP_MATCH_EQUAL,
                    conditionValue: FWP_CONDITION_VALUE0 {
                        r#type: FWP_UINT64,
                        Anonymous: std::mem::transmute_copy(&(&mut luid_val as *mut u64)),
                    },
                };
                for (name, layer) in [
                    ("Permit TUN v4 out", FWPM_LAYER_ALE_AUTH_CONNECT_V4),
                    ("Permit TUN v4 in", FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4),
                    ("Permit TUN v6 out", FWPM_LAYER_ALE_AUTH_CONNECT_V6),
                    ("Permit TUN v6 in", FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6),
                ] {
                    guard.add_filter(name, layer, FWP_ACTION_PERMIT, 12, &[cond_tun])?;
                }

                // Block non-tunnel DNS (port 53) and non-tunnel traffic
                let port53: u16 = 53;
                let cond_dns = FWPM_FILTER_CONDITION0 {
                    fieldKey: FWPM_CONDITION_IP_REMOTE_PORT,
                    matchType: FWP_MATCH_EQUAL,
                    conditionValue: FWP_CONDITION_VALUE0 {
                        r#type: FWP_UINT16,
                        Anonymous: std::mem::transmute_copy(&(port53 as usize)),
                    },
                };
                guard.add_filter(
                    "Block non-tunnel DNS v4",
                    FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                    FWP_ACTION_BLOCK,
                    11,
                    &[cond_dns],
                )?;
                guard.add_filter(
                    "Block non-tunnel DNS v6",
                    FWPM_LAYER_ALE_AUTH_CONNECT_V6,
                    FWP_ACTION_BLOCK,
                    11,
                    &[cond_dns],
                )?;

                for (name, layer) in [
                    ("Block non-tunnel v4 out", FWPM_LAYER_ALE_AUTH_CONNECT_V4),
                    ("Block non-tunnel v4 in", FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4),
                    ("Block non-tunnel v6 out", FWPM_LAYER_ALE_AUTH_CONNECT_V6),
                    ("Block non-tunnel v6 in", FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6),
                ] {
                    guard.add_filter(name, layer, FWP_ACTION_BLOCK, 0, &[])?;
                }

                Ok(())
            })();

            match res {
                Ok(()) => {
                    let err = FwpmTransactionCommit0(guard.handle);
                    if err != 0 {
                        return Err(format!("FwpmTransactionCommit0 failed: 0x{err:08X}"));
                    }
                    Ok(guard)
                }
                Err(e) => {
                    FwpmTransactionAbort0(guard.handle);
                    Err(e)
                }
            }
        }
    }

    unsafe fn add_filter(
        &self,
        name: &str,
        layer: GUID,
        action_type: u32,
        weight_u8: u8,
        conditions: &[FWPM_FILTER_CONDITION0],
    ) -> Result<u64, String> {
        let mut fname = to_wstr(name);
        let mut filter: FWPM_FILTER0 = std::mem::zeroed();
        filter.displayData.name = fname.as_mut_ptr();
        filter.layerKey = layer;
        filter.providerKey = &self.provider_key as *const GUID as *mut GUID;
        filter.subLayerKey = self.sublayer_key;
        filter.weight.r#type = FWP_UINT8;
        filter.weight.Anonymous.uint8 = weight_u8;
        filter.action.r#type = action_type;
        filter.numFilterConditions = conditions.len() as u32;
        if !conditions.is_empty() {
            filter.filterCondition = conditions.as_ptr() as *mut FWPM_FILTER_CONDITION0;
        }
        let mut filter_id: u64 = 0;
        let err = FwpmFilterAdd0(self.handle, &filter, std::ptr::null_mut(), &mut filter_id);
        if err != 0 {
            return Err(format!("FwpmFilterAdd0({name}) failed: 0x{err:08X}"));
        }
        Ok(filter_id)
    }
}

impl Drop for DynamicTunnelWfp {
    fn drop(&mut self) {
        unsafe {
            if !self.handle.is_null() {
                FwpmEngineClose0(self.handle);
                self.handle = std::ptr::null_mut();
            }
        }
    }
}
