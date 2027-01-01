use crate::error::{Result, WraithError};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReleaseManifest {
    pub version: String,
    pub created_utc: String,
    pub files: BTreeMap<String, String>,
    pub public_key_hex: String,
    pub signature_hex: String,
}

pub fn generate_keypair(private_key_path: &Path, public_key_path: &Path) -> Result<(String, String)> {
    let signing_key = SigningKey::generate(&mut OsRng);
    let verifying_key = signing_key.verifying_key();
    let priv_hex = hex::encode(signing_key.to_bytes());
    let pub_hex = hex::encode(verifying_key.to_bytes());
    if let Some(p) = private_key_path.parent() {
        fs::create_dir_all(p)?;
    }
    if let Some(p) = public_key_path.parent() {
        fs::create_dir_all(p)?;
    }
    fs::write(private_key_path, &priv_hex)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(private_key_path, fs::Permissions::from_mode(0o600));
    }
    fs::write(public_key_path, &pub_hex)?;
    Ok((priv_hex, pub_hex))
}

fn manifest_signing_bytes(version: &str, created_utc: &str, files: &BTreeMap<String, String>) -> Vec<u8> {
    let payload = serde_json::json!({
        "version": version,
        "created_utc": created_utc,
        "files": files,
    });
    serde_json::to_vec(&payload).unwrap_or_default()
}

pub fn sha256_file(path: &Path) -> Result<String> {
    let bytes = fs::read(path)?;
    Ok(hex::encode(Sha256::digest(&bytes)))
}

pub fn sign_release_dir(
    release_dir: &Path,
    filenames: &[&str],
    version: &str,
    private_key_path: &Path,
) -> Result<ReleaseManifest> {
    let priv_hex = fs::read_to_string(private_key_path)?.trim().to_string();
    let priv_bytes = hex::decode(&priv_hex)
        .map_err(|_| WraithError::Signature("invalid private key hex".into()))?;
    let key_arr: [u8; 32] = priv_bytes
        .try_into()
        .map_err(|_| WraithError::Signature("private key must be 32 bytes".into()))?;
    let signing_key = SigningKey::from_bytes(&key_arr);
    let pub_hex = hex::encode(signing_key.verifying_key().to_bytes());

    let mut files = BTreeMap::new();
    for name in filenames {
        let p = release_dir.join(name);
        files.insert((*name).to_string(), sha256_file(&p)?);
    }
    let created_utc = chrono::Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string();
    let msg = manifest_signing_bytes(version, &created_utc, &files);
    let sig = signing_key.sign(&msg);
    Ok(ReleaseManifest {
        version: version.to_string(),
        created_utc,
        files,
        public_key_hex: pub_hex,
        signature_hex: hex::encode(sig.to_bytes()),
    })
}

pub fn verify_release_manifest(
    release_dir: &Path,
    manifest: &ReleaseManifest,
    pinned_pub_hex: &str,
) -> Result<()> {
    verify_manifest_inner(release_dir, manifest, pinned_pub_hex, "release-manifest.json")
}

fn verify_manifest_inner(
    release_dir: &Path,
    manifest: &ReleaseManifest,
    pinned_pub_hex: &str,
    manifest_name: &str,
) -> Result<()> {
    let expected = pinned_pub_hex.trim().to_ascii_lowercase();
    if manifest.public_key_hex.trim().to_ascii_lowercase() != expected {
        return Err(WraithError::Signature(
            "manifest public key does not match pinned key".into(),
        ));
    }
    let pub_bytes = hex::decode(&expected)
        .map_err(|_| WraithError::Signature("invalid pinned public key hex".into()))?;
    let pub_arr: [u8; 32] = pub_bytes
        .try_into()
        .map_err(|_| WraithError::Signature("public key must be 32 bytes".into()))?;
    let vk = VerifyingKey::from_bytes(&pub_arr)
        .map_err(|_| WraithError::Signature("malformed Ed25519 public key".into()))?;

    let sig_bytes = hex::decode(manifest.signature_hex.trim())
        .map_err(|_| WraithError::Signature("invalid signature hex".into()))?;
    let sig_arr: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| WraithError::Signature("signature must be 64 bytes".into()))?;
    let sig = Signature::from_bytes(&sig_arr);

    let msg = manifest_signing_bytes(&manifest.version, &manifest.created_utc, &manifest.files);
    vk.verify(&msg, &sig)
        .map_err(|_| WraithError::Signature("Ed25519 signature verification failed".into()))?;

    let actual_files = collect_release_files(release_dir)?;
    for (name, expected_hash) in &manifest.files {
        validate_manifest_path(name)?;
        if !actual_files.contains(name) {
            return Err(WraithError::Io(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!("release file '{}' is missing", name),
            )));
        }
        let actual = sha256_file(&release_dir.join(name))?;
        if actual != *expected_hash {
            return Err(WraithError::Tamper(format!(
                "SHA-256 mismatch for '{}': expected {}, got {}",
                name, expected_hash, actual
            )));
        }
    }
    for name in actual_files {
        if name == manifest_name || name == format!("{}.sig", manifest_name) {
            continue;
        }
        if !manifest.files.contains_key(&name) {
            return Err(WraithError::Tamper(format!(
                "unlisted file in release folder: '{}'", name
            )));
        }
    }
    Ok(())
}
pub fn verify_release_file(
    manifest_path: &Path,
    pinned_pub_hex: &str,
) -> Result<ReleaseManifest> {
    let manifest: ReleaseManifest = serde_json::from_str(&fs::read_to_string(manifest_path)?)?;
    let dir = manifest_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let name = manifest_path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| WraithError::Validation("invalid manifest path".into()))?;
    verify_manifest_inner(dir, &manifest, pinned_pub_hex, name)?;
    Ok(manifest)
}

fn validate_manifest_path(name: &str) -> Result<()> {
    if name.is_empty()
        || name.contains('\\')
        || name.contains(':')
        || name.split('/').any(|part| part.is_empty() || part == "." || part == "..")
    {
        return Err(WraithError::Validation(format!(
            "invalid release manifest path: '{}'", name
        )));
    }
    Ok(())
}

fn collect_release_files(root: &Path) -> Result<BTreeSet<String>> {
    fn walk(dir: &Path, prefix: &str, out: &mut BTreeSet<String>) -> Result<()> {
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            let filename = entry.file_name().into_string().map_err(|_| {
                WraithError::Validation("release folder contains a non-UTF-8 filename".into())
            })?;
            let relative = if prefix.is_empty() {
                filename
            } else {
                format!("{}/{}", prefix, filename)
            };
            let kind = entry.file_type()?;
            if kind.is_dir() {
                walk(&entry.path(), &relative, out)?;
            } else if kind.is_file() {
                out.insert(relative);
            } else {
                return Err(WraithError::Tamper(format!(
                    "release folder contains a symlink or special file: '{}'", relative
                )));
            }
        }
        Ok(())
    }
    let metadata = fs::symlink_metadata(root)?;
    if !metadata.is_dir() {
        return Err(WraithError::Validation("release path is not a directory".into()));
    }
    let mut out = BTreeSet::new();
    walk(root, "", &mut out)?;
    Ok(out)
}

#[cfg(test)]
mod tests {
use super::*;


 struct Fixture{dir:std::path::PathBuf,manifest:ReleaseManifest,public:String}
 impl Fixture{
  fn new()->Self{
   let dir=std::env::temp_dir().join(format!("wraith_sign_{}",rand::random::<u64>()));
   fs::create_dir_all(dir.join("release")).unwrap();
   fs::write(dir.join("release/wraith.bin"),b"RELEASE_BINARY_BYTES").unwrap();
   let (_,public)=generate_keypair(&dir.join("keys/release.key"),&dir.join("keys/release.pub")).unwrap();
   let manifest=sign_release_dir(&dir.join("release"),&["wraith.bin"],"0.1.0",&dir.join("keys/release.key")).unwrap();
   Self{dir,manifest,public}
  }
  fn verify(&self)->Result<()>{verify_release_manifest(&self.dir.join("release"),&self.manifest,&self.public)}
 }
 impl Drop for Fixture{fn drop(&mut self){let _=fs::remove_dir_all(&self.dir);}}


    #[test]
    fn signing_valid_release_verifies() {
assert!(Fixture::new().verify().is_ok());
    }

    #[test]
    fn signing_rejects_wrong_pinned_key() {

 let f=Fixture::new();
 let (_,other)=generate_keypair(&f.dir.join("k2"),&f.dir.join("p2")).unwrap();
 assert!(matches!(verify_release_manifest(&f.dir.join("release"),&f.manifest,&other),Err(WraithError::Signature(_))));

    }

    #[test]
    fn signing_detects_modified_binary() {

 let f=Fixture::new();fs::write(f.dir.join("release/wraith.bin"),b"changed").unwrap();
 assert!(matches!(f.verify(),Err(WraithError::Tamper(_))));

    }

    #[test]
    fn signing_detects_modified_manifest() {

 let mut f=Fixture::new();f.manifest.files.insert("wraith.bin".into(),"00".repeat(32));
 assert!(matches!(f.verify(),Err(WraithError::Signature(_))));

    }

    #[test]
    fn signing_detects_invalid_signature() {

 let mut f=Fixture::new();f.manifest.signature_hex="00".repeat(64);
 assert!(matches!(f.verify(),Err(WraithError::Signature(_))));

    }

    #[test]
    fn signing_detects_missing_file() {

 let f=Fixture::new();fs::remove_file(f.dir.join("release/wraith.bin")).unwrap();
 assert!(f.verify().is_err());

    }

    #[test]
    fn signing_rejects_unlisted_file() {
        let f = Fixture::new();
        fs::write(f.dir.join("release/extra.exe"), b"extra").unwrap();
        assert!(matches!(f.verify(), Err(WraithError::Tamper(m)) if m.contains("unlisted file")));
    }

    #[test]
    fn signing_rejects_unlisted_nested_source_file() {
        let f = Fixture::new();
        fs::create_dir_all(f.dir.join("release/source/src")).unwrap();
        fs::write(f.dir.join("release/source/src/extra.rs"), b"extra").unwrap();
        assert!(matches!(f.verify(), Err(WraithError::Tamper(m)) if m.contains("source/src/extra.rs")));
    }

    #[test]
    fn signing_verifies_clean_release_with_manifest_and_signature() {
        let f = Fixture::new();
        let path = f.dir.join("release/release-manifest.json");
        fs::write(&path, serde_json::to_vec(&f.manifest).unwrap()).unwrap();
        fs::write(f.dir.join("release/release-manifest.json.sig"), &f.manifest.signature_hex).unwrap();
        assert!(verify_release_file(&path, &f.public).is_ok());
    }

    #[test]
    fn signing_verifies_signed_source_files() {
        let f = Fixture::new();
        let release = f.dir.join("release");
        fs::create_dir_all(release.join("source")).unwrap();
        fs::write(release.join("source/Cargo.toml"), b"source").unwrap();
        let key = f.dir.join("keys/release.key");
        let m = sign_release_dir(&release, &["wraith.bin", "source/Cargo.toml"], "0.1.0", &key).unwrap();
        assert!(verify_release_manifest(&release, &m, &f.public).is_ok());
        fs::write(release.join("source/Cargo.toml"), b"changed").unwrap();
        assert!(matches!(verify_release_manifest(&release, &m, &f.public), Err(WraithError::Tamper(_))));
    }

    #[cfg(unix)]
    #[test]
    fn signing_rejects_release_symlinks() {
        let f = Fixture::new();
        std::os::unix::fs::symlink(f.dir.join("release/wraith.bin"), f.dir.join("release/link")).unwrap();
        assert!(matches!(f.verify(), Err(WraithError::Tamper(_))));
    }

    #[test]
    fn signing_rejects_parent_directory_manifest_paths() {
        let f = Fixture::new();
        fs::write(f.dir.join("outside"), b"outside").unwrap();
        let m = sign_release_dir(
            &f.dir.join("release"),
            &["../outside"],
            "0.1.0",
            &f.dir.join("keys/release.key"),
        ).unwrap();
        assert!(matches!(verify_release_manifest(&f.dir.join("release"), &m, &f.public), Err(WraithError::Validation(_))));
    }
}
