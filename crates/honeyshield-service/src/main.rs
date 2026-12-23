#[cfg(windows)]
mod dns_filter_server;
#[cfg(windows)]
mod ipc_server;
#[cfg(windows)]
mod netconfig;
#[cfg(windows)]
mod policy;
#[cfg(windows)]
mod service_mgr;
#[cfg(windows)]
mod split_proxy;
#[cfg(windows)]
mod tunnel_supervisor;
#[cfg(windows)]
mod wfp_cleanup;
#[cfg(windows)]
mod wfp_firewall;
#[cfg(windows)]
mod wireguard_nt;

#[cfg(windows)]
mod windows_app {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;

    use windows_sys::Win32::Foundation::GetLastError;
    use windows_sys::Win32::System::Services::{
        RegisterServiceCtrlHandlerExW, SetServiceStatus, StartServiceCtrlDispatcherW,
        SERVICE_ACCEPT_POWEREVENT, SERVICE_ACCEPT_SHUTDOWN, SERVICE_ACCEPT_STOP,
        SERVICE_CONTROL_INTERROGATE, SERVICE_CONTROL_POWEREVENT, SERVICE_CONTROL_SHUTDOWN,
        SERVICE_CONTROL_STOP, SERVICE_RUNNING, SERVICE_START_PENDING, SERVICE_STATUS,
        SERVICE_STATUS_HANDLE, SERVICE_STOPPED, SERVICE_STOP_PENDING, SERVICE_TABLE_ENTRYW,
        SERVICE_WIN32_OWN_PROCESS,
    };

    use crate::ipc_server::run_pipe_server;
    use crate::service_mgr::{
        emergency_restore_system, ensure_service_running, install_service, stop_service,
        uninstall_service, SERVICE_NAME,
    };
    use crate::tunnel_supervisor::{SupervisorCmd, TunnelSupervisor};
    use crate::wfp_cleanup::cleanup_honeyshield_wfp;

    const PBT_APMRESUMEAUTOMATIC: u32 = 0x0012;
    const PBT_APMRESUMESUSPEND: u32 = 0x0007;

    static mut STATUS_HANDLE: SERVICE_STATUS_HANDLE = std::ptr::null_mut();
    static mut STOP_FLAG: Option<Arc<AtomicBool>> = None;
    static mut SUPERVISOR_REF: Option<Arc<TunnelSupervisor>> = None;

    unsafe fn set_status(state: u32, controls_accepted: u32, win32_exit_code: u32) {
        if STATUS_HANDLE.is_null() {
            return;
        }
        let status = SERVICE_STATUS {
            dwServiceType: SERVICE_WIN32_OWN_PROCESS,
            dwCurrentState: state,
            dwControlsAccepted: controls_accepted,
            dwWin32ExitCode: win32_exit_code,
            dwServiceSpecificExitCode: 0,
            dwCheckPoint: 0,
            dwWaitHint: 3000,
        };
        SetServiceStatus(STATUS_HANDLE, &status);
    }

    unsafe extern "system" fn service_ctrl_handler(
        control: u32,
        event_type: u32,
        _event_data: *mut std::ffi::c_void,
        _context: *mut std::ffi::c_void,
    ) -> u32 {
        match control {
            SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
                set_status(SERVICE_STOP_PENDING, 0, 0);
                if let Some(ref flag) = STOP_FLAG {
                    flag.store(true, Ordering::SeqCst);
                }
                if let Some(ref sup) = SUPERVISOR_REF {
                    let _ = sup.send(SupervisorCmd::Shutdown);
                }
                // Unblock synchronous ConnectNamedPipe in run_pipe_server immediately.
                let _ = std::thread::spawn(|| {
                    let _ = std::fs::OpenOptions::new()
                        .read(true)
                        .write(true)
                        .open(honeyshield_shared::PIPE_NAME);
                });
                0
            }
            SERVICE_CONTROL_POWEREVENT => {
                if event_type == PBT_APMRESUMEAUTOMATIC || event_type == PBT_APMRESUMESUSPEND {
                    if let Some(ref sup) = SUPERVISOR_REF {
                        sup.notify_power_resumed();
                    }
                }
                0
            }
            SERVICE_CONTROL_INTERROGATE => 0,
            _ => 0,
        }
    }

    unsafe extern "system" fn service_main(_argc: u32, _argv: *mut *mut u16) {
        let name_w: Vec<u16> = SERVICE_NAME
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let stop = Arc::new(AtomicBool::new(false));
        let supervisor = Arc::new(TunnelSupervisor::start());
        STOP_FLAG = Some(stop.clone());
        SUPERVISOR_REF = Some(supervisor.clone());

        STATUS_HANDLE = RegisterServiceCtrlHandlerExW(
            name_w.as_ptr(),
            Some(service_ctrl_handler),
            std::ptr::null(),
        );
        if STATUS_HANDLE.is_null() {
            return;
        }
        set_status(SERVICE_START_PENDING, 0, 0);
        set_status(
            SERVICE_RUNNING,
            SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN | SERVICE_ACCEPT_POWEREVENT,
            0,
        );

        let exit_code = match run_pipe_server(stop, supervisor.clone()) {
            Ok(()) => 0,
            Err(err) => {
                let _ = std::fs::create_dir_all(r"C:\ProgramData\HoneyShield");
                let _ = std::fs::write(r"C:\ProgramData\HoneyShield\service-error.log", &err);
                1
            }
        };
        let keep_strict = supervisor.current_policy().kill_switch
            == honeyshield_shared::KillSwitchMode::StrictBoot;
        let _ = supervisor.send(SupervisorCmd::Shutdown);
        if !keep_strict {
            let _ = cleanup_honeyshield_wfp();
        }
        set_status(SERVICE_STOPPED, 0, exit_code);
    }

    pub fn entry() {
        let args: Vec<String> = std::env::args().collect();
        let cmd = args.get(1).map(String::as_str).unwrap_or("help");

        let res: Result<(), String> = match cmd {
            "install" => install_service().map(|()| println!("Installed {SERVICE_NAME}.")),
            "ensure-running" => {
                ensure_service_running().map(|()| println!("{SERVICE_NAME} is running."))
            }
            "stop" => stop_service().map(|()| println!("Stopped {SERVICE_NAME}.")),
            "uninstall" => uninstall_service()
                .map(|()| println!("Uninstalled {SERVICE_NAME} and cleaned WFP state.")),
            "cleanup-firewall" => cleanup_honeyshield_wfp().map(|r| {
                println!(
                    "WFP cleanup complete: filters_removed={}, sublayer_removed={}, provider_removed={}",
                    r.filters_removed, r.sublayer_removed, r.provider_removed
                );
            }),
            "emergency-restore" => emergency_restore_system(false).map(|r| {
                println!("{}", serde_json::to_string_pretty(&r).unwrap_or(r.note.clone()));
            }),
            "run" => {
                if args.iter().any(|a| a == "--console") {
                    println!("Running HoneyShieldService with WireGuardNT engine in console mode...");
                    let supervisor = Arc::new(TunnelSupervisor::start());
                    run_pipe_server(Arc::new(AtomicBool::new(false)), supervisor)
                } else {
                    unsafe {
                        let mut name_w: Vec<u16> =
                            SERVICE_NAME.encode_utf16().chain(std::iter::once(0)).collect();
                        let table = [
                            SERVICE_TABLE_ENTRYW {
                                lpServiceName: name_w.as_mut_ptr(),
                                lpServiceProc: Some(service_main),
                            },
                            SERVICE_TABLE_ENTRYW {
                                lpServiceName: std::ptr::null_mut(),
                                lpServiceProc: None,
                            },
                        ];
                        if StartServiceCtrlDispatcherW(table.as_ptr()) == 0 {
                            Err(format!(
                                "StartServiceCtrlDispatcherW failed (use `run --console` outside SCM): Win32 {}",
                                GetLastError()
                            ))
                        } else {
                            Ok(())
                        }
                    }
                }
            }
            _ => {
                println!(
                    "HoneyShieldService\nUsage:\n  honeyshield-service install\n  honeyshield-service ensure-running\n  honeyshield-service uninstall\n  honeyshield-service cleanup-firewall\n  honeyshield-service emergency-restore\n  honeyshield-service run [--console]"
                );
                Ok(())
            }
        };

        if let Err(e) = res {
            eprintln!("ERROR: {e}");
            std::process::exit(1);
        }
    }
}

fn main() {
    #[cfg(windows)]
    windows_app::entry();

    #[cfg(not(windows))]
    eprintln!("honeyshield-service is Windows-only.");
}
