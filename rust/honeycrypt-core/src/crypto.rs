use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use argon2::{Algorithm, Argon2, Params, Version};
use hkdf::Hkdf;
use rand::rngs::OsRng;
use rand::RngCore;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::error::{HoneyCryptError, Result};
use crate::format::{
    ARGON2_MEMORY_COST, ARGON2_PARALLELISM, ARGON2_TIME_COST, V4_NONCE_LEN, V4_TAG_LEN,
};

pub fn random_bytes(len: usize) -> Vec<u8> {
    let mut buf = vec![0u8; len];
    OsRng.fill_bytes(&mut buf);
    buf
}

pub fn random_array<const N: usize>() -> [u8; N] {
    let mut buf = [0u8; N];
    OsRng.fill_bytes(&mut buf);
    buf
}

pub fn derive_key_argon2id(secret: &[u8], salt: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    let params = Params::new(ARGON2_MEMORY_COST, ARGON2_TIME_COST, ARGON2_PARALLELISM, Some(32))
        .map_err(|e| HoneyCryptError::Crypto(format!("Argon2 params error: {e}")))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut out = Zeroizing::new([0u8; 32]);
    argon2
        .hash_password_into(secret, salt, &mut *out)
        .map_err(|e| HoneyCryptError::Crypto(format!("Argon2id derivation failed: {e}")))?;
    Ok(out)
}

pub fn hash_keyfile(keyfile_path: &Path) -> Result<[u8; 32]> {
    let meta = fs::metadata(keyfile_path).map_err(|e| {
        if e.kind() == io::ErrorKind::NotFound {
            HoneyCryptError::NotFound(format!("Keyfile not found: {}", keyfile_path.display()))
        } else {
            HoneyCryptError::Io(e)
        }
    })?;
    if !meta.is_file() {
        return Err(HoneyCryptError::NotFound(format!(
            "Keyfile not found: {}",
            keyfile_path.display()
        )));
    }

    let mut f = File::open(keyfile_path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 65536];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher.finalize().into())
}

pub fn validate_keyfile_for_encrypt(
    keyfile_path: Option<&Path>,
    keyfile_bytes: Option<&[u8]>,
) -> Result<()> {
    if let Some(bytes) = keyfile_bytes {
        if bytes.is_empty() {
            return Err(HoneyCryptError::InvalidArgument(
                "Keyfile cannot be empty (0 bytes)".into(),
            ));
        }
    }
    if let Some(path) = keyfile_path {
        if !path.as_os_str().is_empty() {
            let meta = fs::metadata(path).map_err(|e| {
                if e.kind() == io::ErrorKind::NotFound {
                    HoneyCryptError::NotFound(format!("Keyfile not found: {}", path.display()))
                } else {
                    HoneyCryptError::Io(e)
                }
            })?;
            if !meta.is_file() {
                return Err(HoneyCryptError::NotFound(format!(
                    "Keyfile not found: {}",
                    path.display()
                )));
            }
            if meta.len() == 0 {
                return Err(HoneyCryptError::InvalidArgument(
                    "Keyfile cannot be empty (0 bytes)".into(),
                ));
            }
        }
    }
    Ok(())
}

/// Domain-separated secret combiner matching `CryptoEngine.combine_secret` in `stable1.2.py`.
pub fn combine_secret(
    password: &str,
    keyfile_path: Option<&Path>,
    keyfile_bytes: Option<&[u8]>,
) -> Result<Zeroizing<[u8; 32]>> {
    let pw_bytes = password.as_bytes();
    let kf_digest: Option<[u8; 32]> = if let Some(bytes) = keyfile_bytes {
        let mut h = Sha256::new();
        h.update(bytes);
        Some(h.finalize().into())
    } else if let Some(path) = keyfile_path {
        if !path.as_os_str().is_empty() {
            Some(hash_keyfile(path)?)
        } else {
            None
        }
    } else {
        None
    };

    let pw_len: u32 = pw_bytes
        .len()
        .try_into()
        .map_err(|_| HoneyCryptError::InvalidArgument("Password too long".into()))?;

    let mut hasher = Sha256::new();
    if let Some(digest) = kf_digest {
        hasher.update(b"HCRYPT4-PW+KF\x00");
        hasher.update(pw_len.to_be_bytes());
        hasher.update(pw_bytes);
        hasher.update(digest);
    } else {
        hasher.update(b"HCRYPT4-PW\x00");
        hasher.update(pw_len.to_be_bytes());
        hasher.update(pw_bytes);
    }
    Ok(Zeroizing::new(hasher.finalize().into()))
}

pub fn derive_v4_master_key(
    password: &str,
    salt: &[u8],
    keyfile_path: Option<&Path>,
    keyfile_bytes: Option<&[u8]>,
) -> Result<Zeroizing<[u8; 32]>> {
    let combined = combine_secret(password, keyfile_path, keyfile_bytes)?;
    derive_key_argon2id(&*combined, salt)
}

pub fn derive_v4_slot_header_key(master_key: &[u8; 32], slot_index: u8) -> Result<Zeroizing<[u8; 32]>> {
    let hk = Hkdf::<Sha256>::new(Some(b"hcrypt-v4-slot-hdr"), master_key);
    let mut okm = Zeroizing::new([0u8; 32]);
    let info = [b"slot-".as_slice(), &[slot_index]].concat();
    hk.expand(&info, &mut *okm)
        .map_err(|e| HoneyCryptError::Crypto(format!("HKDF expand failed: {e}")))?;
    Ok(okm)
}

pub fn derive_v4_carrier_footer_key(
    master_key: &[u8; 32],
    slot_index: u8,
) -> Result<Zeroizing<[u8; 32]>> {
    let hk = Hkdf::<Sha256>::new(Some(b"hcrypt-v4-carr-ftr"), master_key);
    let mut okm = Zeroizing::new([0u8; 32]);
    let info = [b"carr-".as_slice(), &[slot_index]].concat();
    hk.expand(&info, &mut *okm)
        .map_err(|e| HoneyCryptError::Crypto(format!("HKDF expand failed: {e}")))?;
    Ok(okm)
}

pub fn v4_encrypt_gcm(key: &[u8; 32], plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
    let cipher = Aes256Gcm::new_from_slice(key)
        .map_err(|e| HoneyCryptError::Crypto(format!("AES-GCM key init failed: {e}")))?;
    let nonce_bytes = random_array::<V4_NONCE_LEN>();
    let nonce = Nonce::from_slice(&nonce_bytes);
    let ct_and_tag = cipher
        .encrypt(
            nonce,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|e| HoneyCryptError::Crypto(format!("AES-GCM encrypt failed: {e}")))?;

    let mut out = Vec::with_capacity(V4_NONCE_LEN + ct_and_tag.len());
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ct_and_tag);
    Ok(out)
}

pub fn v4_decrypt_gcm(key: &[u8; 32], blob: &[u8], aad: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    if blob.len() < V4_NONCE_LEN + V4_TAG_LEN {
        return None;
    }
    let cipher = Aes256Gcm::new_from_slice(key).ok()?;
    let nonce = Nonce::from_slice(&blob[..V4_NONCE_LEN]);
    let ct_and_tag = &blob[V4_NONCE_LEN..];
    cipher
        .decrypt(
            nonce,
            Payload {
                msg: ct_and_tag,
                aad,
            },
        )
        .ok()
        .map(Zeroizing::new)
}

/// Reject any existing symlink component from filesystem root down to `path`.
pub fn ensure_no_symlink_components(path: &Path) -> Result<()> {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()?.join(path)
    };

    let mut cur = PathBuf::new();
    let mut normal_idx = 0usize;
    for comp in abs.components() {
        match comp {
            Component::Prefix(p) => cur.push(p.as_os_str()),
            Component::RootDir => cur.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                cur.pop();
            }
            Component::Normal(part) => {
                cur.push(part);
                let is_macos_system_link = cfg!(target_os = "macos")
                    && normal_idx == 0
                    && matches!(cur.to_str(), Some("/tmp" | "/var" | "/etc"));
                normal_idx += 1;
                if is_macos_system_link {
                    continue;
                }
                if let Ok(meta) = fs::symlink_metadata(&cur) {
                    if meta.file_type().is_symlink() {
                        return Err(HoneyCryptError::UnsafePath(format!(
                            "Refusing path through symlink: {}",
                            cur.display()
                        )));
                    }
                }
            }
        }
    }
    Ok(())
}

/// Detect identical files across symlinks and hard links.
pub fn is_same_file(path_a: &Path, path_b: &Path) -> bool {
    if let (Ok(ca), Ok(cb)) = (fs::canonicalize(path_a), fs::canonicalize(path_b)) {
        if ca == cb {
            return true;
        }
    }
    same_file::is_same_file(path_a, path_b).unwrap_or(false)
}

/// Publish `tmp_path` to `dest_path` atomically, guaranteeing no-clobber when `allow_overwrite == false`.
pub fn atomic_publish_file(tmp_path: &Path, dest_path: &Path, allow_overwrite: bool) -> Result<()> {
    let dest_abs = if dest_path.is_absolute() {
        dest_path.to_path_buf()
    } else {
        std::env::current_dir()?.join(dest_path)
    };

    if allow_overwrite {
        fs::rename(tmp_path, &dest_abs)?;
        return Ok(());
    }

    if fs::symlink_metadata(&dest_abs).is_ok() {
        return Err(HoneyCryptError::AlreadyExists(format!(
            "Output file already exists: {}",
            dest_abs.display()
        )));
    }

    match fs::hard_link(tmp_path, &dest_abs) {
        Ok(()) => {
            let _ = fs::remove_file(tmp_path);
            return Ok(());
        }
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
            return Err(HoneyCryptError::AlreadyExists(format!(
                "Output file already exists: {}",
                dest_abs.display()
            )));
        }
        Err(_) => {
            // Fallback when hard links are disallowed: create_new (O_EXCL) reserves target atomically
        }
    }

    let mut fout = open_new_output_file(&dest_abs).map_err(|e| {
        if e.kind() == io::ErrorKind::AlreadyExists {
            HoneyCryptError::AlreadyExists(format!(
                "Output file already exists: {}",
                dest_abs.display()
            ))
        } else {
            HoneyCryptError::Io(e)
        }
    })?;

    let copy_res = (|| -> io::Result<()> {
        let mut fin = File::open(tmp_path)?;
        io::copy(&mut fin, &mut fout)?;
        fout.flush()?;
        fout.sync_all()?;
        Ok(())
    })();

    drop(fout);
    if let Err(e) = copy_res {
        let _ = fs::remove_file(&dest_abs);
        return Err(HoneyCryptError::Io(e));
    }
    let _ = secure_delete_file(tmp_path, 1);
    Ok(())
}

fn open_new_output_file(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)
}

/// Best-effort file overwrite-and-unlink: 1 random pass + 1 zero pass + sync_all + random rename + unlink.
///
/// Limitations: cannot guarantee physical erasure on SSD/NVMe wear-leveling, TRIM,
/// copy-on-write filesystems, filesystem journals, VSS/snapshots, backups, or cached OS copies.
pub fn secure_delete_file(file_path: &Path, passes: usize) -> bool {
    let meta = match fs::symlink_metadata(file_path) {
        Ok(m) => m,
        Err(_) => return false,
    };
    if !meta.is_file() {
        return false;
    }

    let file_size = meta.len();
    let chunk_size: usize = 65536;
    let zero_chunk = vec![0u8; chunk_size];
    let random_passes = if passes >= 2 { passes - 1 } else { passes };

    let write_res = (|| -> io::Result<()> {
        let mut f = OpenOptions::new().read(true).write(true).open(file_path)?;
        for _ in 0..random_passes {
            f.seek(SeekFrom::Start(0))?;
            let mut remaining = file_size;
            let mut rand_buf = vec![0u8; chunk_size];
            while remaining > 0 {
                let to_write = (remaining.min(chunk_size as u64)) as usize;
                OsRng.fill_bytes(&mut rand_buf[..to_write]);
                f.write_all(&rand_buf[..to_write])?;
                remaining -= to_write as u64;
            }
            f.flush()?;
            f.sync_all()?;
        }

        // Final zero pass
        f.seek(SeekFrom::Start(0))?;
        let mut remaining = file_size;
        while remaining > 0 {
            let to_write = (remaining.min(chunk_size as u64)) as usize;
            f.write_all(&zero_chunk[..to_write])?;
            remaining -= to_write as u64;
        }
        f.flush()?;
        f.sync_all()?;
        Ok(())
    })();

    if write_res.is_err() {
        return false;
    }

    let rand_hex: String = random_array::<16>()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    if let Some(parent) = file_path.parent() {
        let rand_path = parent.join(format!("{rand_hex}.tmp"));
        if fs::rename(file_path, &rand_path).is_ok() {
            return fs::remove_file(&rand_path).is_ok();
        }
    }
    fs::remove_file(file_path).is_ok()
}

pub fn secure_wipe_file(file_path: &Path) -> bool {
    secure_delete_file(file_path, 2)
}

#[derive(Debug, Clone, Default)]
pub struct WipeSummary {
    pub succeeded: Vec<PathBuf>,
    pub failed: Vec<PathBuf>,
}

/// Best-effort overwrite-and-unlink over multiple source paths, skipping directories,
/// duplicate aliases of the same file, and `exclude_path`.
pub fn wipe_source_files_checked(paths: &[PathBuf], exclude_path: &Path) -> WipeSummary {
    let mut summary = WipeSummary::default();
    let mut unique_targets: Vec<PathBuf> = Vec::new();

    // Deduplicate while files still exist so hardlink/symlink aliases resolve accurately
    for path in paths {
        if path.is_dir() || path == exclude_path || is_same_file(path, exclude_path) {
            continue;
        }
        if unique_targets
            .iter()
            .any(|prev| prev == path || is_same_file(prev, path))
        {
            continue;
        }
        unique_targets.push(path.clone());
    }

    for path in unique_targets {
        if secure_delete_file(&path, 2) {
            summary.succeeded.push(path);
        } else {
            summary.failed.push(path);
        }
    }
    summary
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn new_output_files_are_owner_only() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = tempfile::tempdir().unwrap();
        let output = tmp.path().join("output.bin");
        drop(open_new_output_file(&output).unwrap());

        assert_eq!(
            fs::metadata(output).unwrap().permissions().mode() & 0o077,
            0
        );
    }

    #[test]
    fn test_wipe_source_files_checked_tracks_failures_and_deduplicates() {
        let tmp = tempfile::tempdir().unwrap();
        let f1 = tmp.path().join("source1.txt");
        let missing = tmp.path().join("missing.txt");
        let vault = tmp.path().join("vault.hcrypt");
        let dir = tmp.path().join("folder");
        fs::write(&f1, b"secret1").unwrap();
        fs::write(&vault, b"vault").unwrap();
        fs::create_dir(&dir).unwrap();

        let summary = wipe_source_files_checked(
            &[f1.clone(), f1.clone(), vault.clone(), dir.clone(), missing.clone()],
            &vault,
        );
        assert_eq!(summary.succeeded, vec![f1.clone()]);
        assert_eq!(summary.failed, vec![missing]);
        assert!(!f1.exists());
        assert!(vault.exists());
        assert!(dir.is_dir());
    }
}
