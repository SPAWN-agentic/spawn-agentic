use crate::error::{Result, WraithError};
use chacha20poly1305::{
    aead::{Aead, KeyInit, OsRng},
    ChaCha20Poly1305, Key, Nonce,
};
use rand::RngCore;
use serde::{de::DeserializeOwned, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

const MAGIC: &[u8; 4] = b"WRT1";
const NONCE_LEN: usize = 12;

/// Local key store: on Windows wraps the 32-byte master key with DPAPI (CryptProtectData);
/// on Linux/non-Windows uses a 0600 file-key fallback inside the data directory.
#[derive(Debug, Clone)]
pub struct LocalKeyStore {
    key_path: PathBuf,
}

impl LocalKeyStore {
    pub fn new(data_dir: &Path) -> Self {
        Self {
            key_path: data_dir.join("master.key"),
        }
    }

    pub fn load_or_create_key(&self) -> Result<[u8; 32]> {
        if let Some(parent) = self.key_path.parent() {
            fs::create_dir_all(parent)?;
        }
        if self.key_path.exists() {
            let stored = fs::read(&self.key_path)?;
            let raw = unprotect_bytes(&stored)?;
            if raw.len() != 32 {
                return Err(WraithError::Crypto("invalid master key length".into()));
            }
            let mut key = [0u8; 32];
            key.copy_from_slice(&raw);
            return Ok(key);
        }
        let mut key = [0u8; 32];
        OsRng.fill_bytes(&mut key);
        let protected = protect_bytes(&key)?;
        write_atomic(&self.key_path, &protected)?;
        restrict_file_perms(&self.key_path)?;
        Ok(key)
    }
}

#[cfg(windows)]
fn protect_bytes(plain: &[u8]) -> Result<Vec<u8>> {
    use std::ptr;
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{
        CryptProtectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };

    let in_blob = CRYPT_INTEGER_BLOB {
        cbData: plain.len() as u32,
        pbData: plain.as_ptr() as *mut u8,
    };
    let mut out_blob = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: ptr::null_mut(),
    };
    let ok = unsafe {
        CryptProtectData(
            &in_blob,
            ptr::null(),
            ptr::null(),
            ptr::null_mut(),
            ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out_blob,
        )
    };
    if ok == 0 || out_blob.pbData.is_null() {
        return Err(WraithError::Crypto("DPAPI CryptProtectData failed".into()));
    }
    let slice = unsafe { std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize) };
    let out = slice.to_vec();
    unsafe {
        LocalFree(out_blob.pbData as *mut core::ffi::c_void);
    }
    Ok(out)
}

#[cfg(windows)]
fn unprotect_bytes(protected: &[u8]) -> Result<Vec<u8>> {
    use std::ptr;
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{
        CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };

    let in_blob = CRYPT_INTEGER_BLOB {
        cbData: protected.len() as u32,
        pbData: protected.as_ptr() as *mut u8,
    };
    let mut out_blob = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: ptr::null_mut(),
    };
    let ok = unsafe {
        CryptUnprotectData(
            &in_blob,
            ptr::null_mut(),
            ptr::null(),
            ptr::null_mut(),
            ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out_blob,
        )
    };
    if ok == 0 || out_blob.pbData.is_null() {
        return Err(WraithError::Crypto("DPAPI CryptUnprotectData failed".into()));
    }
    let slice = unsafe { std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize) };
    let out = slice.to_vec();
    unsafe {
        LocalFree(out_blob.pbData as *mut core::ffi::c_void);
    }
    Ok(out)
}

#[cfg(not(windows))]
fn protect_bytes(plain: &[u8]) -> Result<Vec<u8>> {
    Ok(plain.to_vec())
}

#[cfg(not(windows))]
fn unprotect_bytes(protected: &[u8]) -> Result<Vec<u8>> {
    Ok(protected.to_vec())
}

#[cfg(unix)]
fn restrict_file_perms(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    Ok(())
}

#[cfg(not(unix))]
fn restrict_file_perms(_path: &Path) -> Result<()> {
    Ok(())
}

pub fn write_atomic(path: &Path, data: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension("tmp");
    fs::write(&tmp, data)?;
    fs::rename(&tmp, path)?;
    Ok(())
}

pub fn encrypt_bytes(key_bytes: &[u8; 32], plaintext: &[u8]) -> Result<Vec<u8>> {
    let cipher = ChaCha20Poly1305::new(Key::from_slice(key_bytes));
    let mut nonce_bytes = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);
    let ct = cipher
        .encrypt(nonce, plaintext)
        .map_err(|_| WraithError::Crypto("encryption failed".into()))?;
    let mut out = Vec::with_capacity(MAGIC.len() + NONCE_LEN + ct.len());
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ct);
    Ok(out)
}

pub fn decrypt_bytes(key_bytes: &[u8; 32], blob: &[u8]) -> Result<Vec<u8>> {
    if blob.len() < MAGIC.len() + NONCE_LEN + 16 || &blob[..4] != MAGIC {
        return Err(WraithError::Tamper("invalid encrypted envelope header".into()));
    }
    let nonce = Nonce::from_slice(&blob[4..4 + NONCE_LEN]);
    let ct = &blob[4 + NONCE_LEN..];
    let cipher = ChaCha20Poly1305::new(Key::from_slice(key_bytes));
    cipher
        .decrypt(nonce, ct)
        .map_err(|_| WraithError::Tamper("AEAD authentication tag mismatch (tampered or wrong key)".into()))
}

pub fn save_encrypted_json<T: Serialize>(key: &[u8; 32], path: &Path, value: &T) -> Result<()> {
    let json = serde_json::to_vec(value)?;
    let enc = encrypt_bytes(key, &json)?;
    write_atomic(path, &enc)
}

pub fn load_encrypted_json<T: DeserializeOwned>(key: &[u8; 32], path: &Path) -> Result<T> {
    let blob = fs::read(path)?;
    let plain = decrypt_bytes(key, &blob)?;
    Ok(serde_json::from_slice(&plain)?)
}

#[cfg(test)]
mod tests {
use super::*; use serde::{Deserialize,Serialize};


    #[derive(Debug, PartialEq, Serialize, Deserialize)]
    struct SampleSettings { resolver: String, model: String }
    struct Temp(PathBuf);
    impl Temp { fn new()->Self { Self(std::env::temp_dir().join(format!("wraith_crypto_{}",rand::random::<u64>()))) } }
    impl Drop for Temp { fn drop(&mut self){let _=fs::remove_dir_all(&self.0);} }


    #[test]
    fn encrypted_settings_roundtrip() {

 let t=Temp::new(); let key=LocalKeyStore::new(&t.0).load_or_create_key().unwrap();
 let p=t.0.join("settings.enc");
 let s=SampleSettings{resolver:"quad9".into(),model:"general".into()};
 save_encrypted_json(&key,&p,&s).unwrap();
 assert_eq!(load_encrypted_json::<SampleSettings>(&key,&p).unwrap(),s);

    }

    #[test]
    fn encrypted_settings_hide_plaintext() {

 let enc=encrypt_bytes(&[1;32],b"private-network-name").unwrap();
 assert!(!enc.windows(20).any(|w|w==b"private-network-name"));

    }

    #[test]
    fn encrypted_settings_ciphertext_tamper_detected() {

 let mut enc=encrypt_bytes(&[1;32],b"settings").unwrap();
 let last=enc.len()-1; enc[last]^=1;
 assert!(matches!(decrypt_bytes(&[1;32],&enc),Err(WraithError::Tamper(_))));

    }

    #[test]
    fn encrypted_settings_nonce_tamper_detected() {

 let mut enc=encrypt_bytes(&[1;32],b"settings").unwrap(); enc[4]^=1;
 assert!(matches!(decrypt_bytes(&[1;32],&enc),Err(WraithError::Tamper(_))));

    }

    #[test]
    fn encrypted_settings_wrong_key_rejected() {

 let enc=encrypt_bytes(&[1;32],b"settings").unwrap();
 assert!(matches!(decrypt_bytes(&[2;32],&enc),Err(WraithError::Tamper(_))));

    }

    #[test]
    fn encrypted_settings_truncated_data_rejected() {

 assert!(matches!(decrypt_bytes(&[1;32],b"WRT1"),Err(WraithError::Tamper(_))));

    }

    #[test]
    fn encryption_uses_fresh_nonce() {

 assert_ne!(encrypt_bytes(&[1;32],b"same").unwrap(),encrypt_bytes(&[1;32],b"same").unwrap());

    }

    #[test]
    fn local_key_persists_across_loads() {

 let t=Temp::new(); let ks=LocalKeyStore::new(&t.0);
 assert_eq!(ks.load_or_create_key().unwrap(),ks.load_or_create_key().unwrap());

    }


 #[cfg(unix)]
 #[test]
 fn local_key_file_is_private() {
   use std::os::unix::fs::PermissionsExt;
   let t=Temp::new(); LocalKeyStore::new(&t.0).load_or_create_key().unwrap();
   assert_eq!(fs::metadata(t.0.join("master.key")).unwrap().permissions().mode() & 0o777,0o600);
 }

}
