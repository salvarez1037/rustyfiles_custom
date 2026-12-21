//! Secrets kept on disk for the signed-in Windows user only (DPAPI): the archive password vault's file is encrypted with these.
//! Another user, or the same file copied to another computer, cannot read it back.

use windows::Win32::Foundation::{HLOCAL, LocalFree};
use windows::Win32::Security::Cryptography::{CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData, CryptUnprotectData};
use windows::core::PCWSTR;

fn blob_of(data: &[u8]) -> CRYPT_INTEGER_BLOB {
    CRYPT_INTEGER_BLOB { cbData: data.len() as u32, pbData: data.as_ptr() as *mut u8 }
}

/// Copies what DPAPI returned and frees it; `wipe` zeroes it first (the plain text of a secret must not stay in freed memory).
fn take(out: CRYPT_INTEGER_BLOB, wipe: bool) -> Vec<u8> {
    if out.pbData.is_null() {
        return Vec::new();
    }
    unsafe {
        let s = std::slice::from_raw_parts_mut(out.pbData, out.cbData as usize);
        let v = s.to_vec();
        if wipe {
            s.iter_mut().for_each(|b| std::ptr::write_volatile(b, 0));
        }
        let _ = LocalFree(Some(HLOCAL(out.pbData.cast())));
        v
    }
}

/// Encrypts `plain` for the current Windows user. No UI is ever shown (`CRYPTPROTECT_UI_FORBIDDEN`): this runs off the
/// interface thread, where a prompt would have no window.
pub fn protect(plain: &[u8]) -> anyhow::Result<Vec<u8>> {
    let input = blob_of(plain);
    let mut out = CRYPT_INTEGER_BLOB::default();
    unsafe { CryptProtectData(&input, PCWSTR::null(), None, None, None, CRYPTPROTECT_UI_FORBIDDEN, &mut out)? };
    Ok(take(out, false))
}

/// Decrypts what [`protect`] made. Fails for another user's blob, another computer's, or a changed one.
pub fn unprotect(blob: &[u8]) -> anyhow::Result<Vec<u8>> {
    let input = blob_of(blob);
    let mut out = CRYPT_INTEGER_BLOB::default();
    unsafe { CryptUnprotectData(&input, None, None, None, None, CRYPTPROTECT_UI_FORBIDDEN, &mut out)? };
    Ok(take(out, true))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_secret_comes_back_as_it_went() {
        let plain = "pás".as_bytes();
        let blob = protect(plain).unwrap();
        assert!(!blob.windows(plain.len()).any(|w| w == plain), "the blob must not carry the secret as it is");
        assert_eq!(unprotect(&blob).unwrap(), plain);
    }

    #[test]
    fn a_changed_blob_is_refused() {
        let mut blob = protect(b"secret").unwrap();
        let mid = blob.len() / 2;
        blob[mid] ^= 0xff;
        assert!(unprotect(&blob).is_err());
    }
}
