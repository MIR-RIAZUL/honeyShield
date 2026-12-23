use honeyshield_shared::{IpcRequest, IpcResponse};

#[cfg(windows)]
mod win_pipe {
    use super::*;
    use honeyshield_shared::{decode_frame, encode_frame, MAX_IPC_FRAME_BYTES, PIPE_NAME};
    use std::sync::{Mutex, OnceLock};
    use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, HANDLE, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FlushFileBuffers, ReadFile, WriteFile, OPEN_EXISTING,
    };
    use windows_sys::Win32::System::Pipes::WaitNamedPipeW;

    const GENERIC_READ_FLAG: u32 = 0x8000_0000;
    const GENERIC_WRITE_FLAG: u32 = 0x4000_0000;

    struct OwnedPipe(HANDLE);
    unsafe impl Send for OwnedPipe {}

    impl Drop for OwnedPipe {
        fn drop(&mut self) {
            unsafe {
                if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
                    CloseHandle(self.0);
                }
            }
        }
    }

    static CACHED_PIPE: OnceLock<Mutex<Option<OwnedPipe>>> = OnceLock::new();

    fn open_pipe() -> Result<OwnedPipe, String> {
        let pipe_w: Vec<u16> = PIPE_NAME.encode_utf16().chain(std::iter::once(0)).collect();
        unsafe {
            let mut waited = false;
            for _ in 0..2 {
                if WaitNamedPipeW(pipe_w.as_ptr(), 350) != 0 {
                    waited = true;
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(30));
            }
            if !waited {
                let err = GetLastError();
                return Err(format!(
                    "HoneyShieldService is not running (Win32 {err}). Click 'Start Privileged Service (UAC)' on Dashboard or restart HoneyShield VPN Service."
                ));
            }

            let handle: HANDLE = CreateFileW(
                pipe_w.as_ptr(),
                GENERIC_READ_FLAG | GENERIC_WRITE_FLAG,
                0,
                std::ptr::null(),
                OPEN_EXISTING,
                0,
                std::ptr::null_mut(),
            );
            if handle == INVALID_HANDLE_VALUE {
                let err = GetLastError();
                return Err(format!("CreateFileW on pipe failed (Win32 {err})."));
            }
            Ok(OwnedPipe(handle))
        }
    }

    fn exchange_once(handle: HANDLE, frame: &[u8]) -> Result<IpcResponse, String> {
        unsafe {
            let mut offset = 0usize;
            while offset < frame.len() {
                let mut written: u32 = 0;
                if WriteFile(
                    handle,
                    frame[offset..].as_ptr(),
                    (frame.len() - offset) as u32,
                    &mut written,
                    std::ptr::null_mut(),
                ) == 0
                {
                    return Err(format!("WriteFile failed: Win32 {}", GetLastError()));
                }
                offset += written as usize;
            }
            FlushFileBuffers(handle);

            let mut hdr = [0u8; 4];
            let mut read_total = 0usize;
            while read_total < 4 {
                let mut got = 0u32;
                if ReadFile(
                    handle,
                    hdr[read_total..].as_mut_ptr(),
                    (4 - read_total) as u32,
                    &mut got,
                    std::ptr::null_mut(),
                ) == 0
                    || got == 0
                {
                    return Err(format!("ReadFile header failed: Win32 {}", GetLastError()));
                }
                read_total += got as usize;
            }

            let body_len = u32::from_le_bytes(hdr) as usize;
            if body_len > MAX_IPC_FRAME_BYTES {
                return Err(format!("IPC response exceeded {MAX_IPC_FRAME_BYTES} bytes"));
            }

            let mut resp_buf = vec![0u8; 4 + body_len];
            resp_buf[..4].copy_from_slice(&hdr);
            let mut body_read = 0usize;
            while body_read < body_len {
                let mut got = 0u32;
                if ReadFile(
                    handle,
                    resp_buf[4 + body_read..].as_mut_ptr(),
                    (body_len - body_read) as u32,
                    &mut got,
                    std::ptr::null_mut(),
                ) == 0
                    || got == 0
                {
                    return Err(format!("ReadFile body failed: Win32 {}", GetLastError()));
                }
                body_read += got as usize;
            }

            decode_frame::<IpcResponse>(&resp_buf).map_err(|e| e.to_string())
        }
    }

    pub fn send_ipc_request(req: &IpcRequest) -> Result<IpcResponse, String> {
        let frame = encode_frame(req).map_err(|e| e.to_string())?;
        let slot = CACHED_PIPE.get_or_init(|| Mutex::new(None));
        let mut guard = slot
            .lock()
            .map_err(|_| "IPC client mutex poisoned.".to_string())?;

        if let Some(ref pipe) = *guard {
            if let Ok(resp) = exchange_once(pipe.0, &frame) {
                return Ok(resp);
            }
            // Stale or broken pipe (e.g., service restarted): drop handle and reconnect cleanly once.
            *guard = None;
        }

        let pipe = open_pipe()?;
        let resp = exchange_once(pipe.0, &frame)?;
        *guard = Some(pipe);
        Ok(resp)
    }
}

#[cfg(windows)]
pub fn send_ipc_request(req: &IpcRequest) -> Result<IpcResponse, String> {
    win_pipe::send_ipc_request(req)
}

#[cfg(not(windows))]
pub fn send_ipc_request(_req: &IpcRequest) -> Result<IpcResponse, String> {
    Err("Named Pipe IPC is only supported on Windows.".into())
}
