use std::collections::VecDeque;
use std::ffi::c_void;
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

use honeyshield_shared::ServiceLogEntry;
use windows_sys::core::GUID;
use windows_sys::Win32::Foundation::{FreeLibrary, GetLastError, BOOL, FALSE, HMODULE};
use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;
use windows_sys::Win32::Networking::WinSock::{IN6_ADDR, IN_ADDR, SOCKADDR_INET};
use windows_sys::Win32::System::LibraryLoader::{
    GetProcAddress, LoadLibraryExW, LOAD_LIBRARY_SEARCH_APPLICATION_DIR,
    LOAD_LIBRARY_SEARCH_SYSTEM32,
};

pub const WIREGUARD_KEY_LENGTH: usize = 32;
pub type WireGuardAdapterHandle = *mut c_void;

pub const WIREGUARD_PEER_HAS_PUBLIC_KEY: u32 = 1 << 0;
pub const WIREGUARD_PEER_HAS_PRESHARED_KEY: u32 = 1 << 1;
pub const WIREGUARD_PEER_HAS_PERSISTENT_KEEPALIVE: u32 = 1 << 2;
pub const WIREGUARD_PEER_HAS_ENDPOINT: u32 = 1 << 3;
pub const WIREGUARD_PEER_REPLACE_ALLOWED_IPS: u32 = 1 << 5;

pub const WIREGUARD_INTERFACE_HAS_PRIVATE_KEY: u32 = 1 << 1;
pub const WIREGUARD_INTERFACE_HAS_LISTEN_PORT: u32 = 1 << 2;
pub const WIREGUARD_INTERFACE_REPLACE_PEERS: u32 = 1 << 3;

pub const WIREGUARD_ADAPTER_LOG_ON: i32 = 1;
pub const WIREGUARD_ADAPTER_STATE_DOWN: i32 = 0;
pub const WIREGUARD_ADAPTER_STATE_UP: i32 = 1;

#[repr(C)]
#[derive(Copy, Clone)]
pub union WireGuardAllowedIpAddress {
    pub v4: IN_ADDR,
    pub v6: IN6_ADDR,
}

#[repr(C, align(8))]
#[derive(Copy, Clone)]
pub struct WireGuardAllowedIp {
    pub address: WireGuardAllowedIpAddress,
    pub address_family: u16,
    pub cidr: u8,
    pub flags: u32,
}

#[repr(C, align(8))]
#[derive(Copy, Clone)]
pub struct WireGuardPeer {
    pub flags: u32,
    pub reserved: u32,
    pub public_key: [u8; WIREGUARD_KEY_LENGTH],
    pub preshared_key: [u8; WIREGUARD_KEY_LENGTH],
    pub persistent_keepalive: u16,
    pub endpoint: SOCKADDR_INET,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
    pub last_handshake: u64,
    pub allowed_ips_count: u32,
}

#[repr(C, align(8))]
#[derive(Copy, Clone)]
pub struct WireGuardInterface {
    pub flags: u32,
    pub listen_port: u16,
    pub private_key: [u8; WIREGUARD_KEY_LENGTH],
    pub public_key: [u8; WIREGUARD_KEY_LENGTH],
    pub peers_count: u32,
}

const _: () = assert!(std::mem::size_of::<WireGuardAllowedIp>() == 24);
const _: () = assert!(std::mem::size_of::<WireGuardPeer>() == 136);
const _: () = assert!(std::mem::size_of::<WireGuardInterface>() == 80);

pub type LoggerCallback =
    Option<unsafe extern "system" fn(level: i32, timestamp: u64, message: *const u16)>;

type CreateAdapterFn =
    unsafe extern "system" fn(*const u16, *const u16, *const GUID) -> WireGuardAdapterHandle;
type OpenAdapterFn = unsafe extern "system" fn(*const u16) -> WireGuardAdapterHandle;
type CloseAdapterFn = unsafe extern "system" fn(WireGuardAdapterHandle);
type GetAdapterLuidFn = unsafe extern "system" fn(WireGuardAdapterHandle, *mut NET_LUID_LH);
type GetRunningDriverVersionFn = unsafe extern "system" fn() -> u32;
type SetLoggerFn = unsafe extern "system" fn(LoggerCallback);
type SetAdapterLoggingFn = unsafe extern "system" fn(WireGuardAdapterHandle, i32) -> BOOL;
type SetAdapterStateFn = unsafe extern "system" fn(WireGuardAdapterHandle, i32) -> BOOL;
type SetConfigurationFn =
    unsafe extern "system" fn(WireGuardAdapterHandle, *const WireGuardInterface, u32) -> BOOL;
type GetConfigurationFn =
    unsafe extern "system" fn(WireGuardAdapterHandle, *mut WireGuardInterface, *mut u32) -> BOOL;

static LOG_RING: OnceLock<Mutex<VecDeque<ServiceLogEntry>>> = OnceLock::new();

fn ring() -> &'static Mutex<VecDeque<ServiceLogEntry>> {
    LOG_RING.get_or_init(|| Mutex::new(VecDeque::with_capacity(200)))
}

fn scrub_driver_line(raw: &str) -> String {
    // Redact IPv4/IPv6 endpoint addresses inside WireGuardNT logs e.g. "(149.x.x.x:51820)".
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(open) = rest.find('(') {
        out.push_str(&rest[..=open]);
        let after = &rest[open + 1..];
        if let Some(close) = after.find(')') {
            let inner = &after[..close];
            if inner.contains(':') && (inner.contains('.') || inner.contains('[')) {
                if let Some((_, port)) = inner.rsplit_once(':') {
                    out.push_str(&format!("[redacted]:{port})"));
                } else {
                    out.push_str("[redacted])");
                }
            } else {
                out.push_str(inner);
                out.push(')');
            }
            rest = &after[close + 1..];
        } else {
            out.push_str(after);
            rest = "";
        }
    }
    out.push_str(rest);
    out
}

pub fn push_service_log(level: &str, message: impl Into<String>) {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    if let Ok(mut guard) = ring().lock() {
        if guard.len() >= 200 {
            guard.pop_front();
        }
        guard.push_back(ServiceLogEntry {
            timestamp_unix: ts,
            level: level.to_string(),
            message: message.into(),
        });
    }
}

pub fn snapshot_logs() -> Vec<ServiceLogEntry> {
    ring()
        .lock()
        .map(|g| g.iter().cloned().collect())
        .unwrap_or_default()
}

pub fn clear_logs() {
    if let Ok(mut guard) = ring().lock() {
        guard.clear();
    }
}

pub unsafe extern "system" fn driver_logger_callback(
    level: i32,
    _timestamp: u64,
    message: *const u16,
) {
    if message.is_null() {
        return;
    }
    let mut len = 0usize;
    while *message.add(len) != 0 {
        len += 1;
    }
    let raw = String::from_utf16_lossy(std::slice::from_raw_parts(message, len));
    let lvl = match level {
        0 => "INFO",
        1 => "WARN",
        2 => "ERR",
        _ => "LOG",
    };
    push_service_log(lvl, format!("[wireguard-nt] {}", scrub_driver_line(&raw)));
}

pub struct WireGuardNt {
    module: HMODULE,
    pub create_adapter: CreateAdapterFn,
    pub open_adapter: Option<OpenAdapterFn>,
    pub close_adapter: CloseAdapterFn,
    pub get_adapter_luid: GetAdapterLuidFn,
    pub get_running_driver_version: GetRunningDriverVersionFn,
    pub set_logger: SetLoggerFn,
    pub set_adapter_logging: SetAdapterLoggingFn,
    pub set_adapter_state: SetAdapterStateFn,
    pub set_configuration: SetConfigurationFn,
    pub get_configuration: GetConfigurationFn,
}

unsafe impl Send for WireGuardNt {}
unsafe impl Sync for WireGuardNt {}

impl WireGuardNt {
    pub unsafe fn load() -> Result<Self, String> {
        let dll_name: Vec<u16> = "wireguard.dll\0".encode_utf16().collect();
        let module = LoadLibraryExW(
            dll_name.as_ptr(),
            std::ptr::null_mut(),
            LOAD_LIBRARY_SEARCH_APPLICATION_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32,
        );
        if module.is_null() {
            return Err(format!(
                "LoadLibraryExW(wireguard.dll) failed: Win32 error {}",
                GetLastError()
            ));
        }

        macro_rules! resolve {
            ($name:literal, $ty:ty) => {{
                let proc = GetProcAddress(module, concat!($name, "\0").as_ptr());
                match proc {
                    Some(p) => std::mem::transmute::<unsafe extern "system" fn() -> isize, $ty>(p),
                    None => {
                        let err = GetLastError();
                        FreeLibrary(module);
                        return Err(format!("GetProcAddress({}) failed: {}", $name, err));
                    }
                }
            }};
        }

        let open_adapter = GetProcAddress(module, c"WireGuardOpenAdapter".as_ptr().cast::<u8>())
            .map(|p| std::mem::transmute::<unsafe extern "system" fn() -> isize, OpenAdapterFn>(p));

        Ok(Self {
            module,
            create_adapter: resolve!("WireGuardCreateAdapter", CreateAdapterFn),
            open_adapter,
            close_adapter: resolve!("WireGuardCloseAdapter", CloseAdapterFn),
            get_adapter_luid: resolve!("WireGuardGetAdapterLUID", GetAdapterLuidFn),
            get_running_driver_version: resolve!(
                "WireGuardGetRunningDriverVersion",
                GetRunningDriverVersionFn
            ),
            set_logger: resolve!("WireGuardSetLogger", SetLoggerFn),
            set_adapter_logging: resolve!("WireGuardSetAdapterLogging", SetAdapterLoggingFn),
            set_adapter_state: resolve!("WireGuardSetAdapterState", SetAdapterStateFn),
            set_configuration: resolve!("WireGuardSetConfiguration", SetConfigurationFn),
            get_configuration: resolve!("WireGuardGetConfiguration", GetConfigurationFn),
        })
    }

    pub fn last_err_str(context: &str) -> String {
        let err = unsafe { GetLastError() };
        format!("{context}: Win32 error {err} (0x{err:08X})")
    }

    pub unsafe fn set_adapter_up(&self, adapter: WireGuardAdapterHandle) -> Result<(), String> {
        if (self.set_adapter_state)(adapter, WIREGUARD_ADAPTER_STATE_UP) == FALSE {
            return Err(Self::last_err_str("WireGuardSetAdapterState(UP)"));
        }
        Ok(())
    }

    pub unsafe fn set_adapter_down(&self, adapter: WireGuardAdapterHandle) -> Result<(), String> {
        if (self.set_adapter_state)(adapter, WIREGUARD_ADAPTER_STATE_DOWN) == FALSE {
            return Err(Self::last_err_str("WireGuardSetAdapterState(DOWN)"));
        }
        Ok(())
    }
}

impl Drop for WireGuardNt {
    fn drop(&mut self) {
        unsafe {
            if !self.module.is_null() {
                (self.set_logger)(None);
                FreeLibrary(self.module);
                self.module = std::ptr::null_mut();
            }
        }
    }
}

/// Converts Windows FILETIME (100ns intervals since 1601-01-01 UTC) to Unix epoch seconds.
pub fn filetime_to_unix_secs(ft: u64) -> Option<u64> {
    const WINDOWS_TO_UNIX_EPOCH_100NS: u64 = 116_444_736_000_000_000;
    if ft <= WINDOWS_TO_UNIX_EPOCH_100NS {
        return None;
    }
    Some((ft - WINDOWS_TO_UNIX_EPOCH_100NS) / 10_000_000)
}
