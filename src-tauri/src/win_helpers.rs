#[cfg(windows)]
mod inner {
    use std::path::PathBuf;
    use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, ERROR_CANCELLED, WAIT_OBJECT_0,
    };
    use windows_sys::Win32::System::Threading::{
        GetExitCodeProcess, WaitForSingleObject, INFINITE,
    };
    use windows_sys::Win32::UI::Controls::Dialogs::{
        GetSaveFileNameW, OFN_OVERWRITEPROMPT, OFN_PATHMUSTEXIST, OPENFILENAMEW,
    };
    use windows_sys::Win32::UI::Shell::{
        ShellExecuteExW, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_HIDE;

    fn to_wstr(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    pub fn find_service_exe() -> Result<PathBuf, String> {
        let exe = std::env::current_exe().map_err(|e| format!("current_exe failed: {e}"))?;
        let dir = exe
            .parent()
            .ok_or_else(|| "Missing executable parent directory".to_string())?;
        let direct = dir.join("honeyshield-service.exe");
        if direct.exists() {
            return Ok(direct);
        }
        for anc in exe.ancestors().take(4) {
            let candidate = anc.join("honeyshield-service.exe");
            if candidate.exists() {
                return Ok(candidate);
            }
        }
        Err("honeyshield-service.exe not found next to application or in target directory. Build `cargo build -p honeyshield-service` first.".to_string())
    }

    /// Triggers a Windows UAC elevation prompt to execute a HoneyShieldService CLI subcommand.
    pub fn elevate_service_command(subcommand: &str) -> Result<(), String> {
        let svc_exe = find_service_exe()?;
        let verb = to_wstr("runas");
        let file = to_wstr(&svc_exe.to_string_lossy());
        let params = to_wstr(subcommand);

        unsafe {
            let mut sei: SHELLEXECUTEINFOW = std::mem::zeroed();
            sei.cbSize = std::mem::size_of::<SHELLEXECUTEINFOW>() as u32;
            sei.fMask = SEE_MASK_NOCLOSEPROCESS;
            sei.lpVerb = verb.as_ptr();
            sei.lpFile = file.as_ptr();
            sei.lpParameters = params.as_ptr();
            sei.nShow = SW_HIDE;

            if ShellExecuteExW(&mut sei) == 0 {
                let err = GetLastError();
                if err == ERROR_CANCELLED {
                    return Err("Administrator permission (UAC) was cancelled by user.".to_string());
                }
                return Err(format!("UAC elevation failed: Win32 {err}"));
            }

            if !sei.hProcess.is_null() {
                let wait = WaitForSingleObject(sei.hProcess, INFINITE);
                let mut exit_code: u32 = 1;
                if wait == WAIT_OBJECT_0 {
                    let _ = GetExitCodeProcess(sei.hProcess, &mut exit_code);
                }
                CloseHandle(sei.hProcess);
                if exit_code != 0 {
                    return Err(format!(
                        "honeyshield-service {subcommand} exited with code {exit_code}."
                    ));
                }
            }
        }
        Ok(())
    }

    pub fn elevate_ensure_service_running() -> Result<(), String> {
        elevate_service_command("ensure-running")
    }

    /// Opens native Windows Save File dialog cleanly with extension filter.
    pub fn pick_save_file_path(
        default_name: &str,
        ext: &str,
        filter_label: &str,
    ) -> Option<PathBuf> {
        let mut buf = [0u16; 512];
        let sanitized: String = default_name
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        let initial: Vec<u16> = format!("{sanitized}.{ext}").encode_utf16().collect();
        let copy_len = initial.len().min(buf.len() - 1);
        buf[..copy_len].copy_from_slice(&initial[..copy_len]);

        let filter: Vec<u16> =
            format!("{filter_label} (*.{ext})\0*.{ext}\0All Files (*.*)\0*.*\0\0")
                .encode_utf16()
                .collect();
        let def_ext = to_wstr(ext);

        unsafe {
            let mut ofn: OPENFILENAMEW = std::mem::zeroed();
            ofn.lStructSize = std::mem::size_of::<OPENFILENAMEW>() as u32;
            ofn.lpstrFilter = filter.as_ptr();
            ofn.lpstrFile = buf.as_mut_ptr();
            ofn.nMaxFile = buf.len() as u32;
            ofn.lpstrDefExt = def_ext.as_ptr();
            ofn.Flags = OFN_OVERWRITEPROMPT | OFN_PATHMUSTEXIST;
            if GetSaveFileNameW(&mut ofn) != 0 {
                let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
                Some(PathBuf::from(String::from_utf16_lossy(&buf[..len])))
            } else {
                None
            }
        }
    }

    /// Opens native Windows Save File dialog so decrypted `.conf` keys never enter JS memory.
    pub fn pick_export_conf_path(default_name: &str) -> Option<PathBuf> {
        pick_save_file_path(default_name, "conf", "WireGuard Config")
    }
}

#[cfg(not(windows))]
mod inner {
    use std::path::PathBuf;

    pub fn elevate_service_command(_subcommand: &str) -> Result<(), String> {
        Err("Windows service management is only supported on Windows.".to_string())
    }

    pub fn elevate_ensure_service_running() -> Result<(), String> {
        Err("Windows service management is only supported on Windows.".to_string())
    }

    pub fn pick_save_file_path(
        _default_name: &str,
        _ext: &str,
        _filter_label: &str,
    ) -> Option<PathBuf> {
        None
    }

    pub fn pick_export_conf_path(_default_name: &str) -> Option<PathBuf> {
        None
    }
}

pub use inner::{
    elevate_ensure_service_running, elevate_service_command, pick_export_conf_path,
    pick_save_file_path,
};
