use std::ffi::c_void;
use std::thread;
use std::time::Duration;

use honeyshield_shared::PIPE_NAME;
use windows_sys::Win32::Foundation::{
    GetLastError, ERROR_SERVICE_ALREADY_RUNNING, ERROR_SERVICE_DOES_NOT_EXIST, ERROR_SERVICE_EXISTS,
};
use windows_sys::Win32::System::Pipes::WaitNamedPipeW;
use windows_sys::Win32::System::Services::{
    ChangeServiceConfig2W, ChangeServiceConfigW, CloseServiceHandle, ControlService,
    CreateServiceW, DeleteService, OpenSCManagerW, OpenServiceW, QueryServiceStatus, StartServiceW,
    SC_MANAGER_ALL_ACCESS, SERVICE_ALL_ACCESS, SERVICE_CONFIG_DESCRIPTION,
    SERVICE_CONFIG_SERVICE_SID_INFO, SERVICE_CONTROL_STOP, SERVICE_DEMAND_START,
    SERVICE_DESCRIPTIONW, SERVICE_ERROR_NORMAL, SERVICE_NO_CHANGE, SERVICE_RUNNING,
    SERVICE_SID_INFO, SERVICE_SID_TYPE_UNRESTRICTED, SERVICE_STATUS, SERVICE_STOPPED,
    SERVICE_WIN32_OWN_PROCESS,
};

use crate::wfp_cleanup::cleanup_honeyshield_wfp;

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
            SERVICE_DEMAND_START,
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
                    SERVICE_NO_CHANGE,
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
                let _ = cleanup_honeyshield_wfp()?;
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

        cleanup_honeyshield_wfp()?;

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
