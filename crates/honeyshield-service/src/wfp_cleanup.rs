use windows_sys::core::GUID;
use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FwpmEngineClose0, FwpmEngineOpen0, FwpmFilterCreateEnumHandle0, FwpmFilterDeleteById0,
    FwpmFilterDestroyEnumHandle0, FwpmFilterEnum0, FwpmFreeMemory0, FwpmProviderDeleteByKey0,
    FwpmSubLayerDeleteByKey0, FWPM_FILTER0, FWPM_FILTER_ENUM_TEMPLATE0, FWPM_SESSION0,
};
use windows_sys::Win32::System::Rpc::RPC_C_AUTHN_WINNT;

const FWP_E_PROVIDER_NOT_FOUND: u32 = 0x8032_0005;
const FWP_E_SUBLAYER_NOT_FOUND: u32 = 0x8032_0007;

/// Deterministic WFP Provider key owned exclusively by HoneyShield VPN.
pub const HONEYSHIELD_WFP_PROVIDER_GUID: GUID = GUID {
    data1: 0x8e2a9b10,
    data2: 0x4d37,
    data3: 0x4f2c,
    data4: [0x9a, 0x88, 0x10, 0xd4, 0xf2, 0xe3, 0xc9, 0x01],
};

/// Deterministic WFP Sublayer key owned exclusively by HoneyShield VPN.
pub const HONEYSHIELD_WFP_SUBLAYER_GUID: GUID = GUID {
    data1: 0x8e2a9b10,
    data2: 0x4d37,
    data3: 0x4f2c,
    data4: [0x9a, 0x88, 0x10, 0xd4, 0xf2, 0xe3, 0xc9, 0x02],
};

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct WfpCleanupReport {
    pub wfp_reachable: bool,
    pub filters_removed: u32,
    pub sublayer_removed: bool,
    pub provider_removed: bool,
}

fn to_wstr(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

unsafe fn open_wfp_engine() -> Result<HANDLE, u32> {
    let mut name = to_wstr("HoneyShieldServiceWfpCheck");
    let mut session: FWPM_SESSION0 = std::mem::zeroed();
    session.displayData.name = name.as_mut_ptr();
    let mut handle: HANDLE = std::ptr::null_mut();
    let err = FwpmEngineOpen0(
        std::ptr::null(),
        RPC_C_AUTHN_WINNT,
        std::ptr::null(),
        &session,
        &mut handle,
    );
    if err != 0 {
        return Err(err);
    }
    Ok(handle)
}

/// Checks whether the local Base Filtering Engine is reachable and counts any
/// lingering HoneyShield WFP filters (read-only).
pub fn inspect_wfp_state() -> (bool, u32) {
    unsafe {
        let Ok(engine) = open_wfp_engine() else {
            return (false, 0);
        };
        let mut enum_handle: HANDLE = std::ptr::null_mut();
        let mut template: FWPM_FILTER_ENUM_TEMPLATE0 = std::mem::zeroed();
        template.providerKey = &HONEYSHIELD_WFP_PROVIDER_GUID as *const GUID as *mut GUID;
        let err = FwpmFilterCreateEnumHandle0(engine, &template, &mut enum_handle);
        if err != 0 {
            FwpmEngineClose0(engine);
            return (true, 0);
        }
        let mut count = 0u32;
        loop {
            let mut entries: *mut *mut FWPM_FILTER0 = std::ptr::null_mut();
            let mut num_returned: u32 = 0;
            let e = FwpmFilterEnum0(engine, enum_handle, 64, &mut entries, &mut num_returned);
            if e != 0 || num_returned == 0 || entries.is_null() {
                break;
            }
            count = count.saturating_add(num_returned);
            FwpmFreeMemory0(
                &mut entries as *mut *mut *mut FWPM_FILTER0 as *mut *mut std::ffi::c_void,
            );
            if num_returned < 64 {
                break;
            }
        }
        FwpmFilterDestroyEnumHandle0(engine, enum_handle);
        FwpmEngineClose0(engine);
        (true, count)
    }
}

/// Removes all HoneyShield WFP filters, sublayer, and provider so internet
/// connectivity is always restored cleanly on uninstall or recovery.
pub fn cleanup_honeyshield_wfp() -> Result<WfpCleanupReport, String> {
    unsafe {
        let engine = open_wfp_engine()
            .map_err(|e| format!("FwpmEngineOpen0 failed during WFP cleanup: 0x{e:08X}"))?;
        let mut report = WfpCleanupReport {
            wfp_reachable: true,
            ..Default::default()
        };

        let mut enum_handle: HANDLE = std::ptr::null_mut();
        let mut template: FWPM_FILTER_ENUM_TEMPLATE0 = std::mem::zeroed();
        template.providerKey = &HONEYSHIELD_WFP_PROVIDER_GUID as *const GUID as *mut GUID;

        if FwpmFilterCreateEnumHandle0(engine, &template, &mut enum_handle) == 0 {
            let mut ids = Vec::new();
            loop {
                let mut entries: *mut *mut FWPM_FILTER0 = std::ptr::null_mut();
                let mut num_returned: u32 = 0;
                let e = FwpmFilterEnum0(engine, enum_handle, 64, &mut entries, &mut num_returned);
                if e != 0 || num_returned == 0 || entries.is_null() {
                    break;
                }
                let slice = std::slice::from_raw_parts(entries, num_returned as usize);
                for &ptr in slice {
                    if !ptr.is_null() {
                        ids.push((*ptr).filterId);
                    }
                }
                FwpmFreeMemory0(
                    &mut entries as *mut *mut *mut FWPM_FILTER0 as *mut *mut std::ffi::c_void,
                );
                if num_returned < 64 {
                    break;
                }
            }
            FwpmFilterDestroyEnumHandle0(engine, enum_handle);

            for id in ids {
                if FwpmFilterDeleteById0(engine, id) == 0 {
                    report.filters_removed += 1;
                }
            }
        }

        let sub_res = FwpmSubLayerDeleteByKey0(engine, &HONEYSHIELD_WFP_SUBLAYER_GUID);
        if sub_res == 0 {
            report.sublayer_removed = true;
        } else if sub_res != FWP_E_SUBLAYER_NOT_FOUND {
            FwpmEngineClose0(engine);
            return Err(format!("FwpmSubLayerDeleteByKey0 failed: 0x{sub_res:08X}"));
        }

        let prov_res = FwpmProviderDeleteByKey0(engine, &HONEYSHIELD_WFP_PROVIDER_GUID);
        if prov_res == 0 {
            report.provider_removed = true;
        } else if prov_res != FWP_E_PROVIDER_NOT_FOUND {
            FwpmEngineClose0(engine);
            return Err(format!("FwpmProviderDeleteByKey0 failed: 0x{prov_res:08X}"));
        }

        FwpmEngineClose0(engine);
        Ok(report)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn honeyshield_wfp_guids_are_distinct() {
        assert_ne!(
            HONEYSHIELD_WFP_PROVIDER_GUID.data4,
            HONEYSHIELD_WFP_SUBLAYER_GUID.data4
        );
    }
}
