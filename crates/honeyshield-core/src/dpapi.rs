use zeroize::Zeroizing;

#[cfg(windows)]
mod win_dpapi {
    use super::Zeroizing;
    use windows_sys::Win32::Foundation::{GetLastError, LocalFree, HLOCAL};
    use windows_sys::Win32::Security::Cryptography::{
        CryptProtectData, CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };

    const APP_ENTROPY: &[u8] = b"HoneyShield-VPN-Profile-v1";

    struct LocalMemGuard(*mut u8);
    impl Drop for LocalMemGuard {
        fn drop(&mut self) {
            unsafe {
                if !self.0.is_null() {
                    LocalFree(self.0 as HLOCAL);
                    self.0 = std::ptr::null_mut();
                }
            }
        }
    }

    /// Encrypts bytes using per-user Windows DPAPI (`CryptProtectData`).
    pub fn protect_bytes(plaintext: &[u8]) -> Result<Vec<u8>, String> {
        unsafe {
            let in_blob = CRYPT_INTEGER_BLOB {
                cbData: u32::try_from(plaintext.len())
                    .map_err(|_| "payload too large".to_string())?,
                pbData: plaintext.as_ptr() as *mut u8,
            };
            let entropy = CRYPT_INTEGER_BLOB {
                cbData: APP_ENTROPY.len() as u32,
                pbData: APP_ENTROPY.as_ptr() as *mut u8,
            };
            let mut out_blob = CRYPT_INTEGER_BLOB {
                cbData: 0,
                pbData: std::ptr::null_mut(),
            };
            let desc: Vec<u16> = "HoneyShield VPN Profile\0".encode_utf16().collect();
            let ok = CryptProtectData(
                &in_blob,
                desc.as_ptr(),
                &entropy,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out_blob,
            );
            if ok == 0 || out_blob.pbData.is_null() {
                return Err(format!("CryptProtectData failed: Win32 {}", GetLastError()));
            }
            let _guard = LocalMemGuard(out_blob.pbData);
            let slice = std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize);
            Ok(slice.to_vec())
        }
    }

    /// Decrypts bytes encrypted for the current Windows user via `CryptUnprotectData`.
    pub fn unprotect_bytes(ciphertext: &[u8]) -> Result<Zeroizing<Vec<u8>>, String> {
        unsafe {
            let in_blob = CRYPT_INTEGER_BLOB {
                cbData: u32::try_from(ciphertext.len())
                    .map_err(|_| "ciphertext too large".to_string())?,
                pbData: ciphertext.as_ptr() as *mut u8,
            };
            let entropy = CRYPT_INTEGER_BLOB {
                cbData: APP_ENTROPY.len() as u32,
                pbData: APP_ENTROPY.as_ptr() as *mut u8,
            };
            let mut out_blob = CRYPT_INTEGER_BLOB {
                cbData: 0,
                pbData: std::ptr::null_mut(),
            };
            let ok = CryptUnprotectData(
                &in_blob,
                std::ptr::null_mut(),
                &entropy,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out_blob,
            );
            if ok == 0 || out_blob.pbData.is_null() {
                return Err(format!(
                    "CryptUnprotectData failed: Win32 {}",
                    GetLastError()
                ));
            }
            let _guard = LocalMemGuard(out_blob.pbData);
            let slice = std::slice::from_raw_parts_mut(out_blob.pbData, out_blob.cbData as usize);
            let out = Zeroizing::new(slice.to_vec());
            // Wipe temporary buffer returned by DPAPI before LocalFree.
            for b in slice {
                std::ptr::write_volatile(b, 0);
            }
            Ok(out)
        }
    }
}

#[cfg(windows)]
pub use win_dpapi::{protect_bytes, unprotect_bytes};

#[cfg(not(windows))]
pub fn protect_bytes(_plaintext: &[u8]) -> Result<Vec<u8>, String> {
    Err("Windows DPAPI is only available on Windows.".into())
}

#[cfg(not(windows))]
pub fn unprotect_bytes(_ciphertext: &[u8]) -> Result<Zeroizing<Vec<u8>>, String> {
    Err("Windows DPAPI is only available on Windows.".into())
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    #[test]
    fn dpapi_roundtrip_encrypts_and_rejects_tampering() {
        let secret = b"[Interface]\nPrivateKey = TEST_SECRET_VALUE\n";
        let cipher = protect_bytes(secret).expect("DPAPI encrypt should succeed");
        assert_ne!(cipher.as_slice(), secret);
        assert!(
            !cipher.windows(10).any(|w| w == b"PrivateKey"),
            "ciphertext must not contain plaintext"
        );

        let plain = unprotect_bytes(&cipher).expect("DPAPI decrypt should succeed");
        assert_eq!(plain.as_slice(), secret);

        let mut tampered = cipher.clone();
        let mid = tampered.len() / 2;
        tampered[mid] ^= 0xff;
        assert!(unprotect_bytes(&tampered).is_err());
    }
}
