use honeyshield_shared::{IpcRequest, IpcResponse};

#[cfg(windows)]
pub fn send_ipc_request(req: &IpcRequest) -> Result<IpcResponse, String> {
    use honeyshield_shared::{decode_frame, encode_frame, MAX_IPC_FRAME_BYTES, PIPE_NAME};
    use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, HANDLE, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FlushFileBuffers, ReadFile, WriteFile, OPEN_EXISTING,
    };
    use windows_sys::Win32::System::Pipes::WaitNamedPipeW;

    const GENERIC_READ_FLAG: u32 = 0x8000_0000;
    const GENERIC_WRITE_FLAG: u32 = 0x4000_0000;

    let pipe_w: Vec<u16> = PIPE_NAME.encode_utf16().chain(std::iter::once(0)).collect();
    let frame = encode_frame(req).map_err(|e| e.to_string())?;

    unsafe {
        let mut waited = false;
        for _ in 0..3 {
            if WaitNamedPipeW(pipe_w.as_ptr(), 400) != 0 {
                waited = true;
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        if !waited {
            let err = GetLastError();
            return Err(format!(
                "HoneyShieldService pipe unavailable (Win32 {err}). Service is not running."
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

        let res = (|| -> Result<IpcResponse, String> {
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
        })();

        CloseHandle(handle);
        res
    }
}

#[cfg(not(windows))]
pub fn send_ipc_request(_req: &IpcRequest) -> Result<IpcResponse, String> {
    Err("Named Pipe IPC is only supported on Windows.".into())
}
