use windows_sys::core::GUID;
use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FwpmEngineClose0, FwpmEngineOpen0, FwpmFilterCreateEnumHandle0, FwpmFilterDeleteById0,
    FwpmFilterDestroyEnumHandle0, FwpmFilterEnum0, FwpmFreeMemory0, FwpmProviderDeleteByKey0,
    FwpmSubLayerDeleteByKey0, FWPM_FILTER0, FWPM_SESSION0, FWPM_SESSION_FLAG_DYNAMIC,
};
use windows_sys::Win32::System::Rpc::RPC_C_AUTHN_WINNT;

pub const FWP_E_PROVIDER_NOT_FOUND: u32 = 0x8032_0005;
pub const FWP_E_SUBLAYER_NOT_FOUND: u32 = 0x8032_0007;
pub const FWP_E_ALREADY_EXISTS: u32 = 0x8032_0009;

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

pub fn to_wstr(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Opens a Base Filtering Engine (BFE) session handle (`dynamic = true` auto-cleans on close/crash).
pub unsafe fn open_wfp_engine_raw(session_name: &str, dynamic: bool) -> Result<HANDLE, u32> {
    let mut name = to_wstr(session_name);
    let mut session: FWPM_SESSION0 = std::mem::zeroed();
    session.displayData.name = name.as_mut_ptr();
    if dynamic {
        session.flags = FWPM_SESSION_FLAG_DYNAMIC;
    }
    session.txnWaitTimeoutInMSec = windows_sys::Win32::System::Threading::INFINITE;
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

#[inline]
fn guid_eq(a: &GUID, b: &GUID) -> bool {
    a.data1 == b.data1 && a.data2 == b.data2 && a.data3 == b.data3 && a.data4 == b.data4
}

/// Enumerates filter IDs belonging to HoneyShield's WFP provider (`persistent_only = true` filters
/// strictly to `FWPM_FILTER_FLAG_PERSISTENT` standby rules so dynamic tunnel permits stay untouched).
pub unsafe fn enumerate_honeyshield_filter_ids(engine: HANDLE, persistent_only: bool) -> Vec<u64> {
    let mut ids = Vec::new();
    let mut enum_handle: HANDLE = std::ptr::null_mut();

    // Pass NULL template to enumerate all layers/actions reliably (zeroed actionMask=0 matches nothing),
    // then filter strictly by HoneyShield's provider GUID in memory.
    if FwpmFilterCreateEnumHandle0(engine, std::ptr::null(), &mut enum_handle) != 0 {
        return ids;
    }

    loop {
        let mut entries: *mut *mut FWPM_FILTER0 = std::ptr::null_mut();
        let mut num_returned: u32 = 0;
        let e = FwpmFilterEnum0(engine, enum_handle, 128, &mut entries, &mut num_returned);
        if e != 0 || num_returned == 0 || entries.is_null() {
            break;
        }
        let slice = std::slice::from_raw_parts(entries, num_returned as usize);
        for &ptr in slice {
            if ptr.is_null() || (*ptr).providerKey.is_null() {
                continue;
            }
            if !guid_eq(&*(*ptr).providerKey, &HONEYSHIELD_WFP_PROVIDER_GUID) {
                continue;
            }
            if !persistent_only || ((*ptr).flags & 1) != 0 {
                ids.push((*ptr).filterId);
            }
        }
        FwpmFreeMemory0(&mut entries as *mut *mut *mut FWPM_FILTER0 as *mut *mut std::ffi::c_void);
        if num_returned < 128 {
            break;
        }
    }

    FwpmFilterDestroyEnumHandle0(engine, enum_handle);
    ids
}

/// Checks whether the local Base Filtering Engine is reachable and counts all active
/// HoneyShield WFP filters (both dynamic and persistent) under HoneyShield's provider.
pub fn inspect_wfp_state() -> (bool, u32) {
    unsafe {
        let Ok(engine) = open_wfp_engine_raw("HoneyShieldServiceWfpCheck", false) else {
            return (false, 0);
        };
        let count = enumerate_honeyshield_filter_ids(engine, false).len() as u32;
        FwpmEngineClose0(engine);
        (true, count)
    }
}

/// Removes all HoneyShield WFP filters, sublayer, and provider so internet
/// connectivity is always restored cleanly on uninstall or emergency restore.
pub fn cleanup_honeyshield_wfp() -> Result<WfpCleanupReport, String> {
    unsafe {
        let engine = open_wfp_engine_raw("HoneyShieldServiceWfpCleanup", false)
            .map_err(|e| format!("FwpmEngineOpen0 failed during WFP cleanup: 0x{e:08X}"))?;
        let mut report = WfpCleanupReport {
            wfp_reachable: true,
            ..Default::default()
        };

        for id in enumerate_honeyshield_filter_ids(engine, false) {
            if FwpmFilterDeleteById0(engine, id) == 0 {
                report.filters_removed += 1;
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
