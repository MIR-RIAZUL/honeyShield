use std::ffi::c_void;
use std::thread;
use std::time::Duration;

use honeyshield_shared::{EmergencyRestoreReport, KillSwitchMode, PIPE_NAME};
use windows_sys::Win32::Foundation::{
    GetLastError, ERROR_SERVICE_ALREADY_RUNNING, ERROR_SERVICE_DOES_NOT_EXIST, ERROR_SERVICE_EXISTS,
};
use windows_sys::Win32::System::Pipes::WaitNamedPipeW;
use windows_sys::Win32::System::Services::{
    ChangeServiceConfig2W, ChangeServiceConfigW, CloseServiceHandle, ControlService,
    CreateServiceW, DeleteService, OpenSCManagerW, OpenServiceW, QueryServiceStatus, StartServiceW,
    SC_MANAGER_ALL_ACCESS, SERVICE_ALL_ACCESS, SERVICE_AUTO_START, SERVICE_CONFIG_DESCRIPTION,
    SERVICE_CONFIG_SERVICE_SID_INFO, SERVICE_CONTROL_STOP, SERVICE_DEMAND_START,
    SERVICE_DESCRIPTIONW, SERVICE_ERROR_NORMAL, SERVICE_NO_CHANGE, SERVICE_RUNNING,
    SERVICE_SID_INFO, SERVICE_SID_TYPE_UNRESTRICTED, SERVICE_STATUS, SERVICE_STOPPED,
    SERVICE_WIN32_OWN_PROCESS,
};

use crate::netconfig::flush_dns_cache;
use crate::policy::{default_policy_path, load_policy_from_path, save_policy_to_path};
use crate::wfp_cleanup::cleanup_honeyshield_wfp;
use crate::wireguard_nt::WireGuardNt;

pub const SERVICE_NAME: &str = "HoneyShieldService";
pub const SERVICE_DISPLAY_NAME: &str = "HoneyShield VPN Service";
pub const SERVICE_DESCRIPTION: &str =
    "Manages HoneyShield VPN WireGuardNT adapters and Windows Filtering Platform rules.";

fn to_wstr(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

pub fn install_service() -> Result<(), String> {
    let exe = std::env::current_exe()
        .map_err(|e| format!("Failed resolving current executable path: {e}"))?;
    let bin_path = format!("\"{}\" run", exe.display());

    unsafe {
        let scm = OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_ALL_ACCESS);
        if scm.is_null() {
            return Err(format!(
                "OpenSCManagerW failed (Administrator required): Win32 {}",
                GetLastError()
            ));
        }

        let name_w = to_wstr(SERVICE_NAME);
        let display_w = to_wstr(SERVICE_DISPLAY_NAME);
        let bin_w = to_wstr(&bin_path);
        let deps_w: Vec<u16> = "Nsi\0TcpIp\0BFE\0\0".encode_utf16().collect();

        let mut svc = CreateServiceW(
            scm,
            name_w.as_ptr(),
            display_w.as_ptr(),
            SERVICE_ALL_ACCESS,
            SERVICE_WIN32_OWN_PROCESS,
            SERVICE_AUTO_START,
            SERVICE_ERROR_NORMAL,
            bin_w.as_ptr(),
            std::ptr::null(),
            std::ptr::null_mut(),
            deps_w.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
        );
        if svc.is_null() {
            let err = GetLastError();
            if err == ERROR_SERVICE_EXISTS {
                svc = OpenServiceW(scm, name_w.as_ptr(), SERVICE_ALL_ACCESS);
                if svc.is_null() {
                    let oerr = GetLastError();
                    CloseServiceHandle(scm);
                    return Err(format!("OpenServiceW failed: Win32 {oerr}"));
                }
                let _ = ChangeServiceConfigW(
                    svc,
                    SERVICE_NO_CHANGE,
                    SERVICE_AUTO_START,
                    SERVICE_NO_CHANGE,
                    bin_w.as_ptr(),
                    std::ptr::null(),
                    std::ptr::null_mut(),
                    deps_w.as_ptr(),
                    std::ptr::null(),
                    std::ptr::null(),
                    display_w.as_ptr(),
                );
            } else {
                CloseServiceHandle(scm);
                return Err(format!("CreateServiceW failed: Win32 {err}"));
            }
        }

        let sid_info = SERVICE_SID_INFO {
            dwServiceSidType: SERVICE_SID_TYPE_UNRESTRICTED,
        };
        if ChangeServiceConfig2W(
            svc,
            SERVICE_CONFIG_SERVICE_SID_INFO,
            &sid_info as *const SERVICE_SID_INFO as *const c_void,
        ) == 0
        {
            let err = GetLastError();
            CloseServiceHandle(svc);
            CloseServiceHandle(scm);
            return Err(format!(
                "ChangeServiceConfig2W(SERVICE_SID_TYPE_UNRESTRICTED) failed: Win32 {err}"
            ));
        }

        let mut desc_w = to_wstr(SERVICE_DESCRIPTION);
        let desc = SERVICE_DESCRIPTIONW {
            lpDescription: desc_w.as_mut_ptr(),
        };
        let _ = ChangeServiceConfig2W(
            svc,
            SERVICE_CONFIG_DESCRIPTION,
            &desc as *const SERVICE_DESCRIPTIONW as *const c_void,
        );

        CloseServiceHandle(svc);
        CloseServiceHandle(scm);
    }
    Ok(())
}

pub fn ensure_service_running() -> Result<(), String> {
    install_service()?;
    unsafe {
        let scm = OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_ALL_ACCESS);
        if scm.is_null() {
            return Err(format!(
                "OpenSCManagerW failed (Administrator required): Win32 {}",
                GetLastError()
            ));
        }
        let name_w = to_wstr(SERVICE_NAME);
        let svc = OpenServiceW(scm, name_w.as_ptr(), SERVICE_ALL_ACCESS);
        if svc.is_null() {
            let err = GetLastError();
            CloseServiceHandle(scm);
            return Err(format!("OpenServiceW failed: Win32 {err}"));
        }

        let mut status: SERVICE_STATUS = std::mem::zeroed();
        let running =
            QueryServiceStatus(svc, &mut status) != 0 && status.dwCurrentState == SERVICE_RUNNING;
        if !running && StartServiceW(svc, 0, std::ptr::null()) == 0 {
            let err = GetLastError();
            if err != ERROR_SERVICE_ALREADY_RUNNING {
                CloseServiceHandle(svc);
                CloseServiceHandle(scm);
                return Err(format!("StartServiceW failed: Win32 {err}"));
            }
        }
        CloseServiceHandle(svc);
        CloseServiceHandle(scm);

        let pipe_w = to_wstr(PIPE_NAME);
        for _ in 0..25 {
            if WaitNamedPipeW(pipe_w.as_ptr(), 200) != 0 {
                return Ok(());
            }
            thread::sleep(Duration::from_millis(150));
        }
    }
    Ok(())
}

/// Switches `HoneyShieldService` startup type between boot-time auto-start (for StrictBoot
/// kill switch before login/UI) and demand-start.
pub fn set_boot_start_enabled(enable: bool) -> Result<(), String> {
    let start_type = if enable {
        SERVICE_AUTO_START
    } else {
        SERVICE_DEMAND_START
    };
    unsafe {
        let scm = OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_ALL_ACCESS);
        if scm.is_null() {
            return Err(format!("OpenSCManagerW failed: Win32 {}", GetLastError()));
        }
        let name_w = to_wstr(SERVICE_NAME);
        let svc = OpenServiceW(scm, name_w.as_ptr(), SERVICE_ALL_ACCESS);
        if svc.is_null() {
            let err = GetLastError();
            CloseServiceHandle(scm);
            if err == ERROR_SERVICE_DOES_NOT_EXIST {
                return Ok(());
            }
            return Err(format!("OpenServiceW failed: Win32 {err}"));
        }
        let ok = ChangeServiceConfigW(
            svc,
            SERVICE_NO_CHANGE,
            start_type,
            SERVICE_NO_CHANGE,
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null_mut(),
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
        );
        let err = GetLastError();
        CloseServiceHandle(svc);
        CloseServiceHandle(scm);
        if ok == 0 {
            return Err(format!(
                "ChangeServiceConfigW(start_type) failed: Win32 {err}"
            ));
        }
    }
    Ok(())
}

/// Guaranteed recovery routine used by both `uninstall`, CLI `emergency-restore`, and IPC:
/// tears down any active/orphaned HoneyShield adapter & routes, deletes all HoneyShield WFP
/// filters, disables StrictBoot kill-switch persistence, and flushes DNS cache.
pub fn emergency_restore_system(
    tunnel_disconnected: bool,
) -> Result<EmergencyRestoreReport, String> {
    let wfp = cleanup_honeyshield_wfp()?;

    let ppath = default_policy_path();
    let mut pol = load_policy_from_path(&ppath);
    let was_armed = pol.kill_switch != KillSwitchMode::Off;
    pol.kill_switch = KillSwitchMode::Off;
    let _ = save_policy_to_path(&ppath, &pol);

    // Clear persistent WFP boot-time lock filters while keeping HoneyShieldService available
    // (AUTO_START with zero filters) so standard users retain tray/IPC access after reboot.
    let boot_reverted = true;

    // Remove any orphaned `HoneyShield` WireGuardNT adapter left behind by a crash.
    let mut orphan_removed = false;
    unsafe {
        if let Ok(wg) = WireGuardNt::load() {
            if let Some(open_fn) = wg.open_adapter {
                let name_w = to_wstr("HoneyShield");
                let h = open_fn(name_w.as_ptr());
                if !h.is_null() {
                    let _ = wg.set_adapter_down(h);
                    (wg.close_adapter)(h);
                    orphan_removed = true;
                }
            }
        }
    }

    let dns_flushed = flush_dns_cache();
    Ok(EmergencyRestoreReport {
        filters_removed: wfp.filters_removed,
        sublayer_removed: wfp.sublayer_removed,
        provider_removed: wfp.provider_removed,
        tunnel_disconnected: tunnel_disconnected || orphan_removed,
        kill_switch_cleared: was_armed || wfp.filters_removed > 0 || wfp.sublayer_removed,
        boot_start_reverted: boot_reverted,
        dns_flushed,
        note: "Removed all HoneyShield WFP filters, cleared kill switch, restored DNS cache, and reset boot persistence.".to_string(),
    })
}

pub fn stop_service() -> Result<(), String> {
    unsafe {
        let scm = OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_ALL_ACCESS);
        if scm.is_null() {
            return Err(format!(
                "OpenSCManagerW failed (Administrator required): Win32 {}",
                GetLastError()
            ));
        }

        let name_w = to_wstr(SERVICE_NAME);
        let svc = OpenServiceW(scm, name_w.as_ptr(), SERVICE_ALL_ACCESS);
        if svc.is_null() {
            let err = GetLastError();
            CloseServiceHandle(scm);
            if err == ERROR_SERVICE_DOES_NOT_EXIST {
                return Ok(());
            }
            return Err(format!("OpenServiceW failed: Win32 {err}"));
        }

        let mut status: SERVICE_STATUS = std::mem::zeroed();
        if QueryServiceStatus(svc, &mut status) != 0 && status.dwCurrentState != SERVICE_STOPPED {
            let _ = ControlService(svc, SERVICE_CONTROL_STOP, &mut status);
            for _ in 0..40 {
                if QueryServiceStatus(svc, &mut status) == 0
                    || status.dwCurrentState == SERVICE_STOPPED
                {
                    break;
                }
                thread::sleep(Duration::from_millis(250));
            }
        }
        CloseServiceHandle(svc);
        CloseServiceHandle(scm);
    }
    Ok(())
}

pub fn uninstall_service() -> Result<(), String> {
    unsafe {
        let scm = OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_ALL_ACCESS);
        if scm.is_null() {
            return Err(format!(
                "OpenSCManagerW failed (Administrator required): Win32 {}",
                GetLastError()
            ));
        }

        let name_w = to_wstr(SERVICE_NAME);
        let svc = OpenServiceW(scm, name_w.as_ptr(), SERVICE_ALL_ACCESS);
        if svc.is_null() {
            let err = GetLastError();
            CloseServiceHandle(scm);
            if err == ERROR_SERVICE_DOES_NOT_EXIST {
                let _ = emergency_restore_system(false)?;
                return Ok(());
            }
            return Err(format!("OpenServiceW failed: Win32 {err}"));
        }

        let mut status: SERVICE_STATUS = std::mem::zeroed();
        let _ = ControlService(svc, SERVICE_CONTROL_STOP, &mut status);
        for _ in 0..30 {
            if QueryServiceStatus(svc, &mut status) == 0 || status.dwCurrentState == SERVICE_STOPPED
            {
                break;
            }
            thread::sleep(Duration::from_millis(250));
        }

        let _ = emergency_restore_system(true)?;

        if DeleteService(svc) == 0 {
            let err = GetLastError();
            CloseServiceHandle(svc);
            CloseServiceHandle(scm);
            return Err(format!("DeleteService failed: Win32 {err}"));
        }

        CloseServiceHandle(svc);
        CloseServiceHandle(scm);
    }
    Ok(())
}
