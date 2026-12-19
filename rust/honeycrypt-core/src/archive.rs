use std::collections::HashSet;
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use tar::{Archive, Builder, EntryType};

use crate::crypto::{ensure_no_symlink_components, secure_delete_file};
use crate::error::{HoneyCryptError, Result};

pub fn create_tar_from_folder(folder_path: &Path, temp_dir: &Path) -> Result<(PathBuf, String)> {
    let abs_folder = if folder_path.is_absolute() {
        folder_path.to_path_buf()
    } else {
        std::env::current_dir()?.join(folder_path)
    };
    if !abs_folder.is_dir() {
        return Err(HoneyCryptError::InvalidArgument(format!(
            "Not a directory: {}",
            folder_path.display()
        )));
    }

    let base_name = abs_folder
        .file_name()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("vault")
        .to_string();

    let named = tempfile::Builder::new()
        .prefix("hc_tar_")
        .suffix(".tar")
        .tempfile_in(temp_dir)?;
    let (tar_file, tar_path) = named.keep().map_err(|e| HoneyCryptError::Io(e.error))?;

    let build_res: io::Result<()> = (|| {
        let mut builder = Builder::new(tar_file);
        builder.follow_symlinks(false);
        builder.append_dir_all(&base_name, &abs_folder)?;
        builder.finish()?;
        Ok(())
    })();

    if let Err(e) = build_res {
        let _ = secure_delete_file(&tar_path, 1);
        return Err(HoneyCryptError::Io(e));
    }

    Ok((tar_path, format!("{base_name}.tar")))
}

/// Truncate string cleanly at a valid UTF-8 character boundary (`<= max_bytes`).
pub fn truncate_utf8(text: &str, max_bytes: usize) -> Vec<u8> {
    let bytes = text.as_bytes();
    if bytes.len() <= max_bytes {
        return bytes.to_vec();
    }
    let mut end = max_bytes;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    bytes[..end].to_vec()
}

/// Sanitize decrypted slot filename to prevent path injection.
pub fn sanitize_display_name(raw_name: &str) -> String {
    let cleaned = raw_name.replace('\0', "").replace('\\', "/");
    let base = cleaned.split('/').next_back().unwrap_or("").trim();
    if base.is_empty() || base == "." || base == ".." {
        "decrypted.bin".to_string()
    } else {
        base.to_string()
    }
}

#[derive(Clone)]
struct ValidatedEntry {
    is_dir: bool,
    parts: Vec<String>,
}

fn has_windows_drive_prefix(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':'
}

fn validate_tar_entries(tar_path: &Path) -> Result<Vec<ValidatedEntry>> {
    let file = File::open(tar_path)?;
    let mut archive = Archive::new(file);
    let mut seen_files: HashSet<String> = HashSet::new();
    let mut seen_dirs: HashSet<String> = HashSet::new();
    let mut validated = Vec::new();

    for entry_res in archive.entries()? {
        let entry = entry_res?;
        let etype = entry.header().entry_type();
        let raw_bytes = entry.path_bytes();
        let raw_lossy = String::from_utf8_lossy(&raw_bytes);

        if etype == EntryType::Symlink
            || etype == EntryType::Link
            || etype == EntryType::Char
            || etype == EntryType::Block
            || etype == EntryType::Fifo
        {
            return Err(HoneyCryptError::UnsafePath(format!(
                "Blocked unsafe tar member type: {raw_lossy}"
            )));
        }
        let is_dir = match etype {
            EntryType::Directory => true,
            EntryType::Regular | EntryType::Continuous => false,
            _ => {
                return Err(HoneyCryptError::UnsafePath(format!(
                    "Blocked unsupported tar member: {raw_lossy}"
                )));
            }
        };

        if raw_bytes.contains(&0) {
            return Err(HoneyCryptError::UnsafePath(format!(
                "Blocked NUL byte in tar member: {raw_lossy}"
            )));
        }

        let name_str = std::str::from_utf8(&raw_bytes).map_err(|_| {
            HoneyCryptError::UnsafePath(format!("Blocked non-UTF8 path in tar: {raw_lossy}"))
        })?;
        let norm_name = name_str.replace('\\', "/");
        if norm_name.starts_with('/') || has_windows_drive_prefix(&norm_name) {
            return Err(HoneyCryptError::UnsafePath(format!(
                "Blocked absolute path in tar: {name_str}"
            )));
        }

        let parts: Vec<String> = norm_name
            .split('/')
            .filter(|p| !p.is_empty() && *p != ".")
            .map(|p| p.to_string())
            .collect();
        if parts.iter().any(|p| p == "..") {
            return Err(HoneyCryptError::UnsafePath(format!(
                "Blocked path traversal in tar: {name_str}"
            )));
        }
        if parts.is_empty() {
            continue;
        }

        let rel_key = parts.join("/");
        for idx in 1..parts.len() {
            let parent_key = parts[..idx].join("/");
            if seen_files.contains(&parent_key) {
                return Err(HoneyCryptError::UnsafePath(format!(
                    "Blocked file/directory conflict in tar: {name_str}"
                )));
            }
            seen_dirs.insert(parent_key);
        }

        if is_dir {
            if seen_files.contains(&rel_key) {
                return Err(HoneyCryptError::UnsafePath(format!(
                    "Blocked file/directory conflict in tar: {name_str}"
                )));
            }
            seen_dirs.insert(rel_key);
        } else {
            if seen_dirs.contains(&rel_key) || seen_files.contains(&rel_key) {
                return Err(HoneyCryptError::UnsafePath(format!(
                    "Blocked duplicate or conflicting tar member: {name_str}"
                )));
            }
            seen_files.insert(rel_key);
        }

        validated.push(ValidatedEntry { is_dir, parts });
    }

    Ok(validated)
}

pub fn safe_extract_tar(tar_path: &Path, dest_dir: &Path, allow_overwrite: bool) -> Result<()> {
    let dest_abs = if dest_dir.is_absolute() {
        dest_dir.to_path_buf()
    } else {
        std::env::current_dir()?.join(dest_dir)
    };
    ensure_no_symlink_components(&dest_abs)?;

    let validated = validate_tar_entries(tar_path)?;

    if let Ok(meta) = fs::symlink_metadata(&dest_abs) {
        if !allow_overwrite {
            return Err(HoneyCryptError::AlreadyExists(format!(
                "Destination directory already exists (use a new path or allow overwrite): {}",
                dest_abs.display()
            )));
        }
        if !meta.is_dir() || meta.file_type().is_symlink() {
            return Err(HoneyCryptError::AlreadyExists(format!(
                "Destination exists and is not a regular directory: {}",
                dest_abs.display()
            )));
        }
    }

    let dest_parent = dest_abs.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(dest_parent)?;
    ensure_no_symlink_components(dest_parent)?;

    let stage_dir = tempfile::Builder::new()
        .prefix(".hc_tar_stage_")
        .tempdir_in(dest_parent)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(stage_dir.path(), fs::Permissions::from_mode(0o700));
    }
    let stage_real = fs::canonicalize(stage_dir.path())?;

    // Extract validated entries into private staging directory
    let file = File::open(tar_path)?;
    let mut archive = Archive::new(file);
    let mut val_idx = 0usize;
    for entry_res in archive.entries()? {
        let mut entry = entry_res?;
        let raw_bytes = entry.path_bytes();
        let name_str = std::str::from_utf8(&raw_bytes).unwrap_or("");
        let norm_name = name_str.replace('\\', "/");
        let has_parts = norm_name.split('/').any(|p| !p.is_empty() && p != ".");
        if !has_parts {
            continue;
        }
        let v = &validated[val_idx];
        val_idx += 1;

        let mut target_path = stage_real.clone();
        for p in &v.parts {
            target_path.push(p);
        }

        if v.is_dir {
            fs::create_dir_all(&target_path)?;
        } else {
            if let Some(parent) = target_path.parent() {
                fs::create_dir_all(parent)?;
            }
            let target_parent_real = fs::canonicalize(target_path.parent().unwrap())?;
            if target_parent_real != stage_real && !target_parent_real.starts_with(&stage_real) {
                return Err(HoneyCryptError::UnsafePath(format!(
                    "Blocked escaping tar path: {name_str}"
                )));
            }
            let mut fout = File::create(&target_path)?;
            io::copy(&mut entry, &mut fout)?;
            fout.flush()?;
        }
    }

    // Atomic publish if destination does not exist yet
    if fs::symlink_metadata(&dest_abs).is_err() {
        let stage_path = stage_dir.keep();
        if let Err(e) = fs::rename(&stage_path, &dest_abs) {
            let _ = fs::remove_dir_all(&stage_path);
            return Err(HoneyCryptError::Io(e));
        }
        return Ok(());
    }

    if !allow_overwrite {
        return Err(HoneyCryptError::AlreadyExists(format!(
            "Destination directory appeared concurrently: {}",
            dest_abs.display()
        )));
    }

    // Transactional overwrite publish with backup-and-rollback
    let dest_real = fs::canonicalize(&dest_abs)?;
    let backup_dir = tempfile::Builder::new()
        .prefix(".hc_tar_bak_")
        .tempdir_in(dest_parent)?;

    let mut moved_new: Vec<PathBuf> = Vec::new();
    let mut backed_up: Vec<(PathBuf, PathBuf)> = Vec::new();

    let publish_res: Result<()> = (|| {
        for (idx, v) in validated.iter().enumerate() {
            let mut src_item = stage_real.clone();
            let mut dst_item = dest_real.clone();
            for p in &v.parts {
                src_item.push(p);
                dst_item.push(p);
            }

            if let Ok(m) = fs::symlink_metadata(&dst_item) {
                if m.file_type().is_symlink() {
                    return Err(HoneyCryptError::UnsafePath(format!(
                        "Blocked symlink target in destination: {}",
                        dst_item.display()
                    )));
                }
            }

            if v.is_dir {
                if let Ok(m) = fs::symlink_metadata(&dst_item) {
                    if !m.is_dir() {
                        let bak_path = backup_dir.path().join(format!("bak_{idx}"));
                        fs::rename(&dst_item, &bak_path)?;
                        backed_up.push((dst_item.clone(), bak_path));
                        fs::create_dir(&dst_item)?;
                        moved_new.push(dst_item);
                    }
                } else {
                    fs::create_dir(&dst_item)?;
                    moved_new.push(dst_item);
                }
            } else {
                if let Some(parent) = dst_item.parent() {
                    if !parent.exists() {
                        fs::create_dir_all(parent)?;
                    }
                }
                if fs::symlink_metadata(&dst_item).is_ok() {
                    let bak_path = backup_dir.path().join(format!("bak_{idx}"));
                    fs::rename(&dst_item, &bak_path)?;
                    backed_up.push((dst_item.clone(), bak_path));
                }
                fs::rename(&src_item, &dst_item)?;
                moved_new.push(dst_item);
            }
        }
        Ok(())
    })();

    if let Err(err) = publish_res {
        for created in moved_new.iter().rev() {
            if let Ok(m) = fs::symlink_metadata(created) {
                if m.is_dir() {
                    let _ = fs::remove_dir_all(created);
                } else {
                    let _ = fs::remove_file(created);
                }
            }
        }
        for (orig_dst, bak_path) in backed_up.iter().rev() {
            if let Some(parent) = orig_dst.parent() {
                let _ = fs::create_dir_all(parent);
            }
            let _ = fs::rename(bak_path, orig_dst);
        }
        return Err(err);
    }

    Ok(())
}

pub fn unique_nonexistent_path(base_dir: &Path, desired_name: &str, is_archive: bool) -> PathBuf {
    if is_archive {
        let stem = Path::new(desired_name)
            .file_stem()
            .and_then(|s| s.to_str())
            .filter(|s| !s.is_empty())
            .unwrap_or("extracted_vault");
        let mut candidate = base_dir.join(stem);
        let mut idx = 1usize;
        while fs::symlink_metadata(&candidate).is_ok() {
            candidate = base_dir.join(format!("{stem}_{idx}"));
            idx += 1;
        }
        return candidate;
    }

    let direct = base_dir.join(desired_name);
    if fs::symlink_metadata(&direct).is_err() {
        return direct;
    }
    let p = Path::new(desired_name);
    let stem = p.file_stem().and_then(|s| s.to_str()).unwrap_or("decrypted");
    let ext = p
        .extension()
        .and_then(|s| s.to_str())
        .map(|e| format!(".{e}"))
        .unwrap_or_default();

    let mut idx = 1usize;
    loop {
        let candidate = base_dir.join(format!("{stem}_{idx}{ext}"));
        if fs::symlink_metadata(&candidate).is_err() {
            return candidate;
        }
        idx += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_unique_nonexistent_path() {
        let td = tempfile::tempdir().unwrap();
        let base = td.path();

        let first_file = unique_nonexistent_path(base, "secret.txt", false);
        assert_eq!(first_file, base.join("secret.txt"));
        fs::write(&first_file, b"hi").unwrap();
        let second_file = unique_nonexistent_path(base, "secret.txt", false);
        assert_eq!(second_file, base.join("secret_1.txt"));

        let first_dir = unique_nonexistent_path(base, "myfolder.tar", true);
        assert_eq!(first_dir, base.join("myfolder"));
        fs::create_dir(&first_dir).unwrap();
        let second_dir = unique_nonexistent_path(base, "myfolder.tar", true);
        assert_eq!(second_dir, base.join("myfolder_1"));
    }
}
