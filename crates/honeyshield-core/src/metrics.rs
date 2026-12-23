use serde::{Deserialize, Serialize};

use honeyshield_shared::{DnsLeakMode, Ipv6Mode, KillSwitchMode, ProtectionPolicy};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecurityPresetId {
    Everyday,
    Travel,
    Lockdown,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SecurityProfileBundle {
    pub id: SecurityPresetId,
    pub policy: ProtectionPolicy,
    pub auto_connect_unknown_wifi: bool,
    pub auto_connect_unsecured_wifi: bool,
}

pub fn preset_bundle(id: SecurityPresetId) -> SecurityProfileBundle {
    match id {
        SecurityPresetId::Everyday => SecurityProfileBundle {
            id,
            policy: ProtectionPolicy {
                kill_switch: KillSwitchMode::Off,
                allow_lan: true,
                dns_mode: DnsLeakMode::FromConfig,
                custom_dns: Vec::new(),
                doh_template: None,
                dot_hostname: None,
                ipv6_mode: Ipv6Mode::TunnelOrBlock,
            },
            auto_connect_unknown_wifi: false,
            auto_connect_unsecured_wifi: false,
        },
        SecurityPresetId::Travel => SecurityProfileBundle {
            id,
            policy: ProtectionPolicy {
                kill_switch: KillSwitchMode::Dynamic,
                allow_lan: false,
                dns_mode: DnsLeakMode::DoH,
                custom_dns: vec!["9.9.9.9".to_string()],
                doh_template: Some("https://dns.quad9.net/dns-query".to_string()),
                dot_hostname: None,
                ipv6_mode: Ipv6Mode::BlockAll,
            },
            auto_connect_unknown_wifi: true,
            auto_connect_unsecured_wifi: true,
        },
        SecurityPresetId::Lockdown => SecurityProfileBundle {
            id,
            policy: ProtectionPolicy {
                kill_switch: KillSwitchMode::StrictBoot,
                allow_lan: false,
                dns_mode: DnsLeakMode::CustomPlain,
                custom_dns: vec!["9.9.9.9".to_string()],
                doh_template: None,
                dot_hostname: None,
                ipv6_mode: Ipv6Mode::BlockAll,
            },
            auto_connect_unknown_wifi: true,
            auto_connect_unsecured_wifi: true,
        },
    }
}

#[cfg(windows)]
pub fn read_process_working_set_kb(pid: Option<u32>) -> Option<u64> {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::ProcessStatus::{
        K32GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS,
    };
    use windows_sys::Win32::System::Threading::{
        GetCurrentProcess, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
    };

    unsafe {
        let mut pmc: PROCESS_MEMORY_COUNTERS = std::mem::zeroed();
        pmc.cb = std::mem::size_of::<PROCESS_MEMORY_COUNTERS>() as u32;
        match pid {
            None => {
                if K32GetProcessMemoryInfo(GetCurrentProcess(), &mut pmc, pmc.cb) != 0 {
                    Some((pmc.WorkingSetSize / 1024) as u64)
                } else {
                    None
                }
            }
            Some(target_pid) => {
                let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, target_pid);
                if !h.is_null() {
                    let ok = K32GetProcessMemoryInfo(h, &mut pmc, pmc.cb) != 0;
                    CloseHandle(h);
                    if ok {
                        return Some((pmc.WorkingSetSize / 1024) as u64);
                    }
                }
                read_pid_working_set_nt(target_pid)
            }
        }
    }
}

#[cfg(windows)]
fn read_pid_working_set_nt(target_pid: u32) -> Option<u64> {
    use windows_sys::Win32::Foundation::STATUS_INFO_LENGTH_MISMATCH;
    use windows_sys::Win32::System::WindowsProgramming::SYSTEM_PROCESS_INFORMATION;

    #[link(name = "ntdll")]
    extern "system" {
        fn NtQuerySystemInformation(
            system_information_class: i32,
            system_information: *mut core::ffi::c_void,
            system_information_length: u32,
            return_length: *mut u32,
        ) -> i32;
    }

    const SYSTEM_PROCESS_INFORMATION_CLASS: i32 = 5;
    unsafe {
        let mut cap: usize = 256 * 1024;
        for _ in 0..4 {
            let mut buf = vec![0u8; cap];
            let mut needed: u32 = 0;
            let status = NtQuerySystemInformation(
                SYSTEM_PROCESS_INFORMATION_CLASS,
                buf.as_mut_ptr() as *mut core::ffi::c_void,
                buf.len() as u32,
                &mut needed,
            );
            if status == STATUS_INFO_LENGTH_MISMATCH {
                cap = (needed as usize).saturating_add(64 * 1024).max(cap * 2);
                continue;
            }
            if status < 0 {
                return None;
            }
            let mut offset: usize = 0;
            while offset + std::mem::size_of::<SYSTEM_PROCESS_INFORMATION>() <= buf.len() {
                let ptr = buf.as_ptr().add(offset) as *const SYSTEM_PROCESS_INFORMATION;
                let spi = std::ptr::read_unaligned(ptr);
                if spi.UniqueProcessId as usize == target_pid as usize {
                    return Some((spi.WorkingSetSize / 1024) as u64);
                }
                if spi.NextEntryOffset == 0 {
                    break;
                }
                let next = spi.NextEntryOffset as usize;
                offset = offset.saturating_add(next);
            }
            return None;
        }
        None
    }
}

#[cfg(not(windows))]
pub fn read_process_working_set_kb(_pid: Option<u32>) -> Option<u64> {
    None
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    #[test]
    fn reads_current_process_working_set_via_nt_fallback() {
        let pid = std::process::id();
        assert!(read_process_working_set_kb(None).is_some());
        assert!(read_pid_working_set_nt(pid).is_some());
    }
}
