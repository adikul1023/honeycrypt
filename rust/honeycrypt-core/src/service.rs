use std::collections::HashSet;
use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use rand::rngs::OsRng;
use rand::seq::SliceRandom;
use rand::Rng;
use zeroize::{Zeroize, Zeroizing};

use crate::archive::{
    create_tar_from_folder, safe_extract_tar, sanitize_display_name, truncate_utf8,
};
use crate::compress::{
    compress_if_beneficial_bytes, stream_compress_if_beneficial, BoundedZlibDecompressor,
};
use crate::crypto::{
    atomic_publish_file, combine_secret, derive_v4_carrier_footer_key, derive_v4_master_key,
    derive_v4_slot_header_key, ensure_no_symlink_components, is_same_file, random_array,
    random_bytes, secure_delete_file, secure_wipe_file, v4_decrypt_gcm, v4_encrypt_gcm,
    validate_keyfile_for_encrypt,
};
use crate::error::{HoneyCryptError, Result};
use crate::format::{
    calc_cipher_len, pack_carrier_plain, pack_chunk_aad, unpack_carrier_plain, PlainSlotHeader,
    V4_CARRIER_ENC_LEN, V4_CARRIER_SALT_LEN, V4_CARRIER_TABLE_LEN, V4_DEFAULT_CHUNK_SIZE,
    V4_DEFAULT_MAX_STREAM_BYTES, V4_FLAG_ARCHIVE, V4_FLAG_COMPRESSED, V4_HEADER_LEN,
    V4_MAX_INMEM_BYTES, V4_MAX_NAME_LEN, V4_MAX_PLAIN_BYTES, V4_MAX_SLOTS, V4_NONCE_LEN,
    V4_SALT_LEN, V4_SLOT_ENC_LEN, V4_SLOT_MAGIC, V4_SLOT_PLAIN_LEN, V4_SLOT_TYPE_PAYLOAD,
    V4_SLOT_TYPE_SELFDESTRUCT, V4_TAG_LEN,
};
use crate::password;

#[derive(Clone)]
pub enum PayloadInput {
    Path(PathBuf),
    Bytes { data: Vec<u8>, filename: Option<String> },
}

#[derive(Clone)]
pub struct PayloadSpec {
    pub input: PayloadInput,
    pub password: String,
    pub keyfile_path: Option<PathBuf>,
    pub keyfile_bytes: Option<Vec<u8>>,
}

#[derive(Clone, Default)]
pub struct EncryptOptions {
    pub padding_target_mb: f64,
    pub selfdestruct_password: Option<String>,
    pub selfdestruct_keyfile_path: Option<PathBuf>,
    pub carrier_path: Option<PathBuf>,
    pub allow_overwrite: bool,
}

#[derive(Debug, Clone)]
pub struct SlotStats {
    pub compressed: bool,
    pub is_archive: bool,
    pub original_size: u64,
    pub final_size: u64,
    pub savings_percent: f64,
}

#[derive(Debug, Clone)]
pub struct EncryptResult {
    pub format_version: &'static str,
    pub final_size: u64,
    pub carrier_used: bool,
    pub slots_stats: Vec<SlotStats>,
    pub fake_password_1: Option<String>,
    pub fake_password_2: Option<String>,
}

#[derive(Debug, Clone)]
pub struct SlotMetadata {
    pub filename: String,
    pub is_archive: bool,
    pub is_compressed: bool,
    pub orig_plain_len: u64,
    pub carrier_detected: bool,
}

#[derive(Debug, Clone)]
pub enum DecryptOutcome {
    OkFile {
        format_version: &'static str,
        filename: String,
        is_archive: bool,
        output_path: PathBuf,
        carrier_detected: bool,
    },
    OkBytes {
        format_version: &'static str,
        filename: String,
        is_archive: bool,
        data: Vec<u8>,
        carrier_detected: bool,
    },
    Cancelled,
    Wiped,
    WipeFailed,
    NotMatched,
}

#[derive(Clone)]
pub struct DecryptOptions {
    pub keyfile_path: Option<PathBuf>,
    pub keyfile_bytes: Option<Vec<u8>>,
    pub max_file_bytes: u64,
    pub max_inmem_bytes: u64,
    pub max_plain_bytes: u64,
}

impl Default for DecryptOptions {
    fn default() -> Self {
        Self {
            keyfile_path: None,
            keyfile_bytes: None,
            max_file_bytes: V4_MAX_PLAIN_BYTES,
            max_inmem_bytes: V4_MAX_INMEM_BYTES,
            max_plain_bytes: V4_DEFAULT_MAX_STREAM_BYTES,
        }
    }
}

struct PreparedPayload {
    slot_index: usize,
    password: String,
    keyfile_path: Option<PathBuf>,
    keyfile_bytes: Option<Vec<u8>>,
    stream_path: PathBuf,
    is_compressed: bool,
    is_archive: bool,
    original_size: u64,
    final_size: u64,
    display_name: String,
    stats: SlotStats,
    cipher_len: u64,
    payload_key: [u8; 32],
    data_offset: u64,
}

struct PreparedSelfDestruct {
    slot_index: usize,
    password: String,
    keyfile_path: Option<PathBuf>,
}

struct ProbedSlot {
    container_offset: u64,
    slot_type: u8,
    is_compressed: bool,
    is_archive: bool,
    payload_key: Zeroizing<[u8; 32]>,
    data_offset: u64,
    cipher_len: u64,
    chunk_size: u32,
    orig_plain_len: u64,
    filename: String,
}

fn write_random_bytes(fout: &mut File, count: u64) -> Result<()> {
    let mut remaining = count;
    while remaining > 0 {
        let n = remaining.min(65536) as usize;
        let chunk = random_bytes(n);
        fout.write_all(&chunk)?;
        remaining -= n as u64;
    }
    Ok(())
}

fn stream_encrypt_chunks(
    src: &mut File,
    plain_len: u64,
    payload_key: &[u8; 32],
    fout: &mut File,
    chunk_size: u32,
) -> Result<()> {
    if plain_len == 0 {
        let aad = pack_chunk_aad(0, true);
        let enc = v4_encrypt_gcm(payload_key, &[], &aad)?;
        fout.write_all(&enc)?;
        return Ok(());
    }

    let mut remaining = plain_len;
    let mut chunk_idx: u64 = 0;
    let mut buf = vec![0u8; chunk_size as usize];

    while remaining > 0 {
        let to_read = remaining.min(chunk_size as u64) as usize;
        src.read_exact(&mut buf[..to_read])?;
        remaining -= to_read as u64;
        let is_last = remaining == 0;
        let aad = pack_chunk_aad(chunk_idx, is_last);
        let enc = v4_encrypt_gcm(payload_key, &buf[..to_read], &aad)?;
        fout.write_all(&enc)?;
        chunk_idx += 1;
    }
    buf.zeroize();
    Ok(())
}

fn prepare_slot_input(spec: &PayloadSpec, temp_dir: &Path) -> Result<(PreparedPayload, Vec<PathBuf>)> {
    let mut temp_files: Vec<PathBuf> = Vec::new();
    let mut is_archive = false;

    let (stream_path, was_comp, orig_size, final_size, display_name) = match &spec.input {
        PayloadInput::Path(in_path) => {
            let meta = fs::metadata(in_path).map_err(|e| {
                if e.kind() == io::ErrorKind::NotFound {
                    HoneyCryptError::NotFound(format!("Input path does not exist: {}", in_path.display()))
                } else {
                    HoneyCryptError::Io(e)
                }
            })?;
            let (raw_path, d_name) = if meta.is_dir() {
                is_archive = true;
                let (tar_path, arc_name) = create_tar_from_folder(in_path, temp_dir)?;
                temp_files.push(tar_path.clone());
                (tar_path, arc_name)
            } else if meta.is_file() {
                let name = in_path
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("decrypted.bin")
                    .to_string();
                (in_path.clone(), name)
            } else {
                return Err(HoneyCryptError::NotFound(format!(
                    "Input path does not exist: {}",
                    in_path.display()
                )));
            };

            let comp = stream_compress_if_beneficial(&raw_path, temp_dir)?;
            temp_files.extend(comp.temp_files);
            (
                comp.stream_path,
                comp.was_compressed,
                comp.original_size,
                comp.final_size,
                d_name,
            )
        }
        PayloadInput::Bytes { data, filename } => {
            let orig_sz = data.len() as u64;
            let (comp_data, was_comp) = compress_if_beneficial_bytes(data)?;
            let final_sz = comp_data.len() as u64;
            let named = tempfile::Builder::new().prefix("hc_mem_").tempfile_in(temp_dir)?;
            let (mut f, mem_path) = named.keep().map_err(|e| HoneyCryptError::Io(e.error))?;
            f.write_all(&comp_data)?;
            f.flush()?;
            temp_files.push(mem_path.clone());
            let d_name = filename.clone().unwrap_or_else(|| "decrypted.bin".to_string());
            (mem_path, was_comp, orig_sz, final_sz, d_name)
        }
    };

    let savings_percent = if was_comp && orig_size > 0 {
        ((orig_size - final_size) as f64 / orig_size as f64) * 100.0
    } else {
        0.0
    };
    let stats = SlotStats {
        compressed: was_comp,
        is_archive,
        original_size: orig_size,
        final_size,
        savings_percent,
    };

    let prep = PreparedPayload {
        slot_index: 0,
        password: spec.password.clone(),
        keyfile_path: spec.keyfile_path.clone(),
        keyfile_bytes: spec.keyfile_bytes.clone(),
        stream_path,
        is_compressed: was_comp,
        is_archive,
        original_size: orig_size,
        final_size,
        display_name,
        stats,
        cipher_len: 0,
        payload_key: [0u8; 32],
        data_offset: 0,
    };

    Ok((prep, temp_files))
}

pub fn encrypt_v4_container(
    output_path: &Path,
    payload_specs: &[PayloadSpec],
    opts: &EncryptOptions,
) -> Result<EncryptResult> {
    let total_slots = payload_specs.len() + usize::from(opts.selfdestruct_password.is_some());
    if total_slots < 1 {
        return Err(HoneyCryptError::InvalidArgument(
            "At least one payload slot is required".into(),
        ));
    }
    if total_slots > V4_MAX_SLOTS {
        return Err(HoneyCryptError::InvalidArgument(format!(
            "v0x04 supports at most {V4_MAX_SLOTS} total slots (real + decoys + self-destruct)"
        )));
    }
    if opts.padding_target_mb < 0.0 || !opts.padding_target_mb.is_finite() {
        return Err(HoneyCryptError::InvalidArgument(
            "Padding size must be non-negative".into(),
        ));
    }

    ensure_no_symlink_components(output_path)?;
    let out_abs = if output_path.is_absolute() {
        output_path.to_path_buf()
    } else {
        std::env::current_dir()?.join(output_path)
    };
    let out_parent = out_abs.parent().unwrap_or_else(|| Path::new("."));
    let out_canonical_guess = match fs::canonicalize(out_parent) {
        Ok(p) => p.join(out_abs.file_name().unwrap_or_default()),
        Err(_) => out_abs.clone(),
    };

    if let Some(carrier) = &opts.carrier_path {
        let meta = fs::metadata(carrier).map_err(|_| {
            HoneyCryptError::NotFound(format!("Carrier file not found: {}", carrier.display()))
        })?;
        if !meta.is_file() {
            return Err(HoneyCryptError::NotFound(format!(
                "Carrier file not found: {}",
                carrier.display()
            )));
        }
        if is_same_file(carrier, output_path) {
            return Err(HoneyCryptError::InvalidArgument(
                "Output path cannot overwrite the carrier file".into(),
            ));
        }
    }

    let mut seen_creds: HashSet<[u8; 32]> = HashSet::new();
    for spec in payload_specs {
        validate_keyfile_for_encrypt(spec.keyfile_path.as_deref(), spec.keyfile_bytes.as_deref())?;
        if let PayloadInput::Path(in_path) = &spec.input {
            if is_same_file(in_path, output_path) {
                return Err(HoneyCryptError::InvalidArgument(format!(
                    "Output path cannot overwrite or reside inside input path: {}",
                    in_path.display()
                )));
            }
            if let Ok(in_real) = fs::canonicalize(in_path) {
                if in_real.is_dir() && out_canonical_guess.starts_with(&in_real) {
                    return Err(HoneyCryptError::InvalidArgument(format!(
                        "Output path cannot overwrite or reside inside input path: {}",
                        in_path.display()
                    )));
                }
            }
        }
        if let Some(kf) = &spec.keyfile_path {
            if is_same_file(kf, output_path) {
                return Err(HoneyCryptError::InvalidArgument(format!(
                    "Output path cannot overwrite keyfile: {}",
                    kf.display()
                )));
            }
        }
        let cred = combine_secret(
            &spec.password,
            spec.keyfile_path.as_deref(),
            spec.keyfile_bytes.as_deref(),
        )?;
        if !seen_creds.insert(*cred) {
            return Err(HoneyCryptError::InvalidArgument(
                "All real, decoy, and self-destruct credentials (password + keyfile) must be distinct"
                    .into(),
            ));
        }
    }

    if let Some(sd_pw) = &opts.selfdestruct_password {
        validate_keyfile_for_encrypt(opts.selfdestruct_keyfile_path.as_deref(), None)?;
        if let Some(sd_kf) = &opts.selfdestruct_keyfile_path {
            if is_same_file(sd_kf, output_path) {
                return Err(HoneyCryptError::InvalidArgument(
                    "Output path cannot overwrite self-destruct keyfile".into(),
                ));
            }
        }
        let sd_cred = combine_secret(sd_pw, opts.selfdestruct_keyfile_path.as_deref(), None)?;
        if !seen_creds.insert(*sd_cred) {
            return Err(HoneyCryptError::InvalidArgument(
                "Self-destruct credential must differ from all real and decoy credentials".into(),
            ));
        }
    }

    if !opts.allow_overwrite && fs::symlink_metadata(output_path).is_ok() {
        return Err(HoneyCryptError::AlreadyExists(format!(
            "Output file already exists: {}",
            output_path.display()
        )));
    }

    let work_dir = tempfile::Builder::new().prefix("hc_work_").tempdir()?;
    let mut all_temp_files: Vec<PathBuf> = Vec::new();
    let mut prepared_payloads: Vec<PreparedPayload> = Vec::with_capacity(payload_specs.len());

    let run_res: Result<(u64, Vec<SlotStats>)> = (|| {
        for spec in payload_specs {
            let (prep, temps) = prepare_slot_input(spec, work_dir.path())?;
            all_temp_files.extend(temps);
            prepared_payloads.push(prep);
        }

        let mut sd_slot: Option<PreparedSelfDestruct> = opts
            .selfdestruct_password
            .as_ref()
            .map(|pw| PreparedSelfDestruct {
                slot_index: 0,
                password: pw.clone(),
                keyfile_path: opts.selfdestruct_keyfile_path.clone(),
            });

        let mut rng = OsRng;
        let mut slot_pool: Vec<usize> = (0..V4_MAX_SLOTS).collect();
        slot_pool.shuffle(&mut rng);

        for (i, p) in prepared_payloads.iter_mut().enumerate() {
            p.slot_index = slot_pool[i];
            p.cipher_len = calc_cipher_len(p.final_size, V4_DEFAULT_CHUNK_SIZE)?;
            p.payload_key = random_array::<32>();
        }
        if let Some(ref mut sd) = sd_slot {
            sd.slot_index = slot_pool[prepared_payloads.len()];
        }

        let mut placement_indices: Vec<usize> = (0..prepared_payloads.len()).collect();
        placement_indices.shuffle(&mut rng);

        let num_gaps = placement_indices.len() + 1;
        let mut base_gaps: Vec<u64> = (0..num_gaps)
            .map(|_| 1024 + rng.gen_range(0..4096))
            .collect();
        let total_payload_bytes: u64 = prepared_payloads.iter().map(|p| p.cipher_len).sum();
        let min_container_size =
            V4_HEADER_LEN as u64 + base_gaps.iter().sum::<u64>() + total_payload_bytes;

        let target_bytes = if opts.padding_target_mb > 0.0 {
            (opts.padding_target_mb * 1024.0 * 1024.0) as u64
        } else {
            0
        };
        if target_bytes > min_container_size {
            let extra_padding = target_bytes - min_container_size;
            let weights: Vec<u64> = (0..num_gaps).map(|_| 1 + rng.gen_range(0..100)).collect();
            let total_w: u64 = weights.iter().sum();
            let mut allocated = 0u64;
            for idx in 0..(num_gaps - 1) {
                let add = (extra_padding * weights[idx]) / total_w;
                base_gaps[idx] += add;
                allocated += add;
            }
            base_gaps[num_gaps - 1] += extra_padding - allocated;
        }

        let container_salt = random_array::<V4_SALT_LEN>();
        fs::create_dir_all(out_parent)?;

        let tmp_named = tempfile::Builder::new()
            .prefix(".hc_tmp_")
            .tempfile_in(out_parent)?;
        let (mut fout, tmp_out_path) = tmp_named.keep().map_err(|e| HoneyCryptError::Io(e.error))?;

        let write_res: Result<u64> = (|| {
            let mut container_offset: u64 = 0;
            if let Some(carrier) = &opts.carrier_path {
                let mut fcar = File::open(carrier)?;
                container_offset = io::copy(&mut fcar, &mut fout)?;
            }

            fout.write_all(&vec![0u8; V4_HEADER_LEN])?;

            for (g_idx, &p_idx) in placement_indices.iter().enumerate() {
                write_random_bytes(&mut fout, base_gaps[g_idx])?;
                let cur_pos = fout.stream_position()?;
                let data_offset = cur_pos - container_offset - (V4_HEADER_LEN as u64);

                let stream_path = prepared_payloads[p_idx].stream_path.clone();
                let final_size = prepared_payloads[p_idx].final_size;
                let payload_key = prepared_payloads[p_idx].payload_key;
                prepared_payloads[p_idx].data_offset = data_offset;

                let mut fin = File::open(&stream_path)?;
                stream_encrypt_chunks(
                    &mut fin,
                    final_size,
                    &payload_key,
                    &mut fout,
                    V4_DEFAULT_CHUNK_SIZE,
                )?;
            }

            write_random_bytes(&mut fout, base_gaps[num_gaps - 1])?;

            let mut encrypted_headers: Vec<Vec<u8>> = (0..V4_MAX_SLOTS)
                .map(|_| random_bytes(V4_SLOT_ENC_LEN))
                .collect();

            for p in &prepared_payloads {
                let s_idx = p.slot_index as u8;
                let master_key = derive_v4_master_key(
                    &p.password,
                    &container_salt,
                    p.keyfile_path.as_deref(),
                    p.keyfile_bytes.as_deref(),
                )?;
                let hdr_key = derive_v4_slot_header_key(&master_key, s_idx)?;

                let mut flags = 0u8;
                if p.is_compressed {
                    flags |= V4_FLAG_COMPRESSED;
                }
                if p.is_archive {
                    flags |= V4_FLAG_ARCHIVE;
                }

                let name_utf8 = truncate_utf8(&p.display_name, V4_MAX_NAME_LEN);
                let mut padded_name = [0u8; V4_MAX_NAME_LEN];
                padded_name[..name_utf8.len()].copy_from_slice(&name_utf8);
                if name_utf8.len() < V4_MAX_NAME_LEN {
                    let pad_bytes = random_bytes(V4_MAX_NAME_LEN - name_utf8.len());
                    padded_name[name_utf8.len()..].copy_from_slice(&pad_bytes);
                }

                let plain_hdr = PlainSlotHeader {
                    magic: V4_SLOT_MAGIC,
                    slot_type: V4_SLOT_TYPE_PAYLOAD,
                    flags,
                    payload_key: p.payload_key,
                    data_offset: p.data_offset,
                    cipher_len: p.cipher_len,
                    stored_stream_len: p.final_size,
                    chunk_size: V4_DEFAULT_CHUNK_SIZE,
                    orig_plain_len: p.original_size,
                    name_len: name_utf8.len() as u16,
                    name_bytes: padded_name,
                };
                let aad = [b"HCRYPT4-SLOT".as_slice(), &[s_idx]].concat();
                encrypted_headers[p.slot_index] =
                    v4_encrypt_gcm(&hdr_key, &plain_hdr.to_bytes(), &aad)?;
            }

            if let Some(ref sd) = sd_slot {
                let s_idx = sd.slot_index as u8;
                let master_key = derive_v4_master_key(
                    &sd.password,
                    &container_salt,
                    sd.keyfile_path.as_deref(),
                    None,
                )?;
                let hdr_key = derive_v4_slot_header_key(&master_key, s_idx)?;
                let plain_hdr = PlainSlotHeader {
                    magic: V4_SLOT_MAGIC,
                    slot_type: V4_SLOT_TYPE_SELFDESTRUCT,
                    flags: 0,
                    payload_key: random_array::<32>(),
                    data_offset: 0,
                    cipher_len: 0,
                    stored_stream_len: 0,
                    chunk_size: V4_DEFAULT_CHUNK_SIZE,
                    orig_plain_len: 0,
                    name_len: 0,
                    name_bytes: random_array::<V4_MAX_NAME_LEN>(),
                };
                let aad = [b"HCRYPT4-SLOT".as_slice(), &[s_idx]].concat();
                encrypted_headers[sd.slot_index] =
                    v4_encrypt_gcm(&hdr_key, &plain_hdr.to_bytes(), &aad)?;
            }

            let end_pos = fout.stream_position()?;
            fout.seek(SeekFrom::Start(container_offset))?;
            fout.write_all(&container_salt)?;
            for hdr_blob in &encrypted_headers {
                fout.write_all(hdr_blob)?;
            }
            fout.seek(SeekFrom::Start(end_pos))?;

            if opts.carrier_path.is_some() {
                let footer_salt = random_array::<V4_CARRIER_SALT_LEN>();
                let mut footer_slots: Vec<Vec<u8>> = (0..V4_MAX_SLOTS)
                    .map(|_| random_bytes(V4_CARRIER_ENC_LEN))
                    .collect();
                let plain_carrier = pack_carrier_plain(container_offset);

                for p in &prepared_payloads {
                    let s_idx = p.slot_index as u8;
                    let f_master = derive_v4_master_key(
                        &p.password,
                        &footer_salt,
                        p.keyfile_path.as_deref(),
                        p.keyfile_bytes.as_deref(),
                    )?;
                    let f_key = derive_v4_carrier_footer_key(&f_master, s_idx)?;
                    let aad = [b"HCRYPT4-CARR".as_slice(), &[s_idx]].concat();
                    footer_slots[p.slot_index] = v4_encrypt_gcm(&f_key, &plain_carrier, &aad)?;
                }
                if let Some(ref sd) = sd_slot {
                    let s_idx = sd.slot_index as u8;
                    let f_master = derive_v4_master_key(
                        &sd.password,
                        &footer_salt,
                        sd.keyfile_path.as_deref(),
                        None,
                    )?;
                    let f_key = derive_v4_carrier_footer_key(&f_master, s_idx)?;
                    let aad = [b"HCRYPT4-CARR".as_slice(), &[s_idx]].concat();
                    footer_slots[sd.slot_index] = v4_encrypt_gcm(&f_key, &plain_carrier, &aad)?;
                }

                for f_blob in &footer_slots {
                    fout.write_all(f_blob)?;
                }
                fout.write_all(&footer_salt)?;
            }

            let final_size = fout.stream_position()?;
            fout.flush()?;
            fout.sync_all()?;
            Ok(final_size)
        })();

        drop(fout);
        let final_size = match write_res {
            Ok(sz) => sz,
            Err(e) => {
                let _ = secure_delete_file(&tmp_out_path, 1);
                return Err(e);
            }
        };

        if let Err(e) = atomic_publish_file(&tmp_out_path, output_path, opts.allow_overwrite) {
            let _ = secure_delete_file(&tmp_out_path, 1);
            return Err(e);
        }

        let stats: Vec<SlotStats> = prepared_payloads.iter().map(|p| p.stats.clone()).collect();
        Ok((final_size, stats))
    })();

    for p in &mut prepared_payloads {
        p.payload_key.zeroize();
        p.password.zeroize();
    }
    for tf in &all_temp_files {
        if tf.exists() {
            let _ = secure_delete_file(tf, 1);
        }
    }

    let (final_size, slots_stats) = run_res?;
    Ok(EncryptResult {
        format_version: "0x04",
        final_size,
        carrier_used: opts.carrier_path.is_some(),
        slots_stats,
        fake_password_1: None,
        fake_password_2: None,
    })
}

pub fn encrypt_v4_standard(
    real_input: PayloadInput,
    fake_input: PayloadInput,
    real_password: &str,
    output_path: &Path,
    real_keyfile_path: Option<PathBuf>,
    opts: &EncryptOptions,
) -> Result<EncryptResult> {
    let mut fake_password_1 = password::generate_weak();
    while Some(fake_password_1.as_str()) == Some(real_password)
        || opts.selfdestruct_password.as_deref() == Some(fake_password_1.as_str())
    {
        fake_password_1 = password::generate_weak();
    }

    let min_strong = 12usize.max(real_password.chars().count());
    let mut fake_password_2 = password::generate_strong(min_strong);
    while fake_password_2 == real_password
        || fake_password_2 == fake_password_1
        || opts.selfdestruct_password.as_deref() == Some(fake_password_2.as_str())
    {
        fake_password_2 = password::generate_strong(min_strong);
    }

    let specs = vec![
        PayloadSpec {
            input: real_input,
            password: real_password.to_string(),
            keyfile_path: real_keyfile_path.clone(),
            keyfile_bytes: None,
        },
        PayloadSpec {
            input: fake_input.clone(),
            password: fake_password_1.clone(),
            keyfile_path: real_keyfile_path.clone(),
            keyfile_bytes: None,
        },
        PayloadSpec {
            input: fake_input,
            password: fake_password_2.clone(),
            keyfile_path: real_keyfile_path,
            keyfile_bytes: None,
        },
    ];

    let mut res = encrypt_v4_container(output_path, &specs, opts)?;
    res.fake_password_1 = Some(fake_password_1);
    res.fake_password_2 = Some(fake_password_2);
    Ok(res)
}

fn probe_v4_header_at(
    fin: &mut File,
    container_offset: u64,
    password: &str,
    keyfile_path: Option<&Path>,
    keyfile_bytes: Option<&[u8]>,
    file_size: u64,
    max_plain_bytes: u64,
) -> Result<Option<ProbedSlot>> {
    fin.seek(SeekFrom::Start(container_offset))?;
    let mut hdr_blob = vec![0u8; V4_HEADER_LEN];
    if fin.read_exact(&mut hdr_blob).is_err() {
        return Ok(None);
    }

    let container_salt = &hdr_blob[..V4_SALT_LEN];
    let master_key = derive_v4_master_key(password, container_salt, keyfile_path, keyfile_bytes)?;

    let mut matched_plain: Option<Zeroizing<Vec<u8>>> = None;
    for s_idx in 0..V4_MAX_SLOTS {
        let start = V4_SALT_LEN + (s_idx * V4_SLOT_ENC_LEN);
        let slot_enc = &hdr_blob[start..start + V4_SLOT_ENC_LEN];
        let hdr_key = derive_v4_slot_header_key(&master_key, s_idx as u8)?;
        let aad = [b"HCRYPT4-SLOT".as_slice(), &[s_idx as u8]].concat();
        if let Some(pt) = v4_decrypt_gcm(&hdr_key, slot_enc, &aad) {
            if pt.len() == V4_SLOT_PLAIN_LEN && pt[0..4] == V4_SLOT_MAGIC && matched_plain.is_none()
            {
                matched_plain = Some(pt);
            }
        }
    }

    let pt = match matched_plain {
        Some(p) => p,
        None => return Ok(None),
    };

    let slot = PlainSlotHeader::from_bytes(&pt)?;
    if slot.slot_type != V4_SLOT_TYPE_PAYLOAD && slot.slot_type != V4_SLOT_TYPE_SELFDESTRUCT {
        return Err(HoneyCryptError::Integrity("Invalid v0x04 slot type".into()));
    }
    if (slot.flags & !(V4_FLAG_COMPRESSED | V4_FLAG_ARCHIVE)) != 0 {
        return Err(HoneyCryptError::Integrity("Invalid v0x04 payload flags".into()));
    }
    if (slot.name_len as usize) > V4_MAX_NAME_LEN {
        return Err(HoneyCryptError::Integrity(
            "Invalid v0x04 filename length".into(),
        ));
    }

    let is_compressed = (slot.flags & V4_FLAG_COMPRESSED) != 0;
    if slot.slot_type == V4_SLOT_TYPE_SELFDESTRUCT {
        if slot.data_offset != 0
            || slot.cipher_len != 0
            || slot.stored_stream_len != 0
            || slot.orig_plain_len != 0
        {
            return Err(HoneyCryptError::Integrity(
                "Invalid v0x04 self-destruct slot metadata".into(),
            ));
        }
    } else {
        if slot.chunk_size < 1024 || slot.chunk_size > 16 * 1024 * 1024 {
            return Err(HoneyCryptError::Integrity(
                "Invalid v0x04 chunk size in slot header".into(),
            ));
        }
        let effective_limit = max_plain_bytes.min(V4_MAX_PLAIN_BYTES);
        if slot.orig_plain_len > effective_limit {
            return Err(HoneyCryptError::SizeLimit(
                "Authenticated plaintext length exceeds safety limit".into(),
            ));
        }
        if !is_compressed && slot.stored_stream_len != slot.orig_plain_len {
            return Err(HoneyCryptError::Integrity(
                "Uncompressed stream length does not match plaintext length".into(),
            ));
        }
        if is_compressed && slot.stored_stream_len > slot.orig_plain_len {
            return Err(HoneyCryptError::Integrity(
                "Compressed stream length exceeds original plaintext length".into(),
            ));
        }
        let expected_cipher_len = calc_cipher_len(slot.stored_stream_len, slot.chunk_size)?;
        if slot.cipher_len != expected_cipher_len {
            return Err(HoneyCryptError::Integrity(
                "Slot ciphertext length does not match canonical chunk framing".into(),
            ));
        }
        let trailer_reserve = if container_offset > 0 {
            V4_CARRIER_TABLE_LEN as u64
        } else {
            0
        };
        let available_data = file_size
            .saturating_sub(container_offset)
            .saturating_sub(V4_HEADER_LEN as u64)
            .saturating_sub(trailer_reserve);
        let end_offset = slot
            .data_offset
            .checked_add(slot.cipher_len)
            .ok_or_else(|| HoneyCryptError::Integrity("Slot payload offset overflow".into()))?;
        if end_offset > available_data {
            return Err(HoneyCryptError::Integrity(
                "Slot payload bounds exceed container size".into(),
            ));
        }
    }

    let raw_decoded = std::str::from_utf8(&slot.name_bytes[..slot.name_len as usize])
        .map_err(|_| HoneyCryptError::Integrity("Invalid UTF-8 filename in slot header".into()))?;
    let filename = sanitize_display_name(raw_decoded);

    Ok(Some(ProbedSlot {
        container_offset,
        slot_type: slot.slot_type,
        is_compressed,
        is_archive: (slot.flags & V4_FLAG_ARCHIVE) != 0,
        payload_key: Zeroizing::new(slot.payload_key),
        data_offset: slot.data_offset,
        cipher_len: slot.cipher_len,
        chunk_size: slot.chunk_size,
        orig_plain_len: slot.orig_plain_len,
        filename,
    }))
}

fn probe_v4_carrier_footer(
    fin: &mut File,
    file_size: u64,
    password: &str,
    keyfile_path: Option<&Path>,
    keyfile_bytes: Option<&[u8]>,
) -> Result<Option<u64>> {
    if file_size < (V4_HEADER_LEN + V4_CARRIER_TABLE_LEN) as u64 {
        return Ok(None);
    }

    fin.seek(SeekFrom::Start(file_size - (V4_CARRIER_TABLE_LEN as u64)))?;
    let mut footer_blob = vec![0u8; V4_CARRIER_TABLE_LEN];
    if fin.read_exact(&mut footer_blob).is_err() {
        return Ok(None);
    }

    let footer_salt = &footer_blob[V4_CARRIER_TABLE_LEN - V4_CARRIER_SALT_LEN..];
    let f_master = derive_v4_master_key(password, footer_salt, keyfile_path, keyfile_bytes)?;

    let mut matched_offset: Option<u64> = None;
    for s_idx in 0..V4_MAX_SLOTS {
        let start = s_idx * V4_CARRIER_ENC_LEN;
        let enc_entry = &footer_blob[start..start + V4_CARRIER_ENC_LEN];
        let f_key = derive_v4_carrier_footer_key(&f_master, s_idx as u8)?;
        let aad = [b"HCRYPT4-CARR".as_slice(), &[s_idx as u8]].concat();
        if let Some(pt) = v4_decrypt_gcm(&f_key, enc_entry, &aad) {
            if let Some(c_offset) = unpack_carrier_plain(&pt) {
                if matched_offset.is_none() {
                    matched_offset = Some(c_offset);
                }
            }
        }
    }

    match matched_offset {
        Some(off)
            if off > 0 && off <= file_size - (V4_HEADER_LEN + V4_CARRIER_TABLE_LEN) as u64 =>
        {
            Ok(Some(off))
        }
        _ => Ok(None),
    }
}

fn stream_decrypt_v4_payload(
    fin: &mut File,
    slot: &ProbedSlot,
    out_stream: &mut dyn Write,
) -> Result<()> {
    let data_start = slot.container_offset + (V4_HEADER_LEN as u64) + slot.data_offset;
    let mut remaining_cipher = slot.cipher_len;
    let enc_chunk_stride = (V4_NONCE_LEN + (slot.chunk_size as usize) + V4_TAG_LEN) as u64;

    if slot.cipher_len < (V4_NONCE_LEN + V4_TAG_LEN) as u64 {
        return Err(HoneyCryptError::Integrity(
            "Corrupted slot ciphertext length".into(),
        ));
    }

    fin.seek(SeekFrom::Start(data_start))?;
    let mut decomp = if slot.is_compressed {
        Some(BoundedZlibDecompressor::new(slot.orig_plain_len))
    } else {
        None
    };

    let mut chunk_idx: u64 = 0;
    let mut total_written: u64 = 0;
    let mut blob = vec![0u8; enc_chunk_stride as usize];

    while remaining_cipher > 0 {
        let to_read = remaining_cipher.min(enc_chunk_stride) as usize;
        fin.read_exact(&mut blob[..to_read]).map_err(|_| {
            HoneyCryptError::Integrity("Unexpected EOF in encrypted payload stream".into())
        })?;
        remaining_cipher -= to_read as u64;
        let is_last = remaining_cipher == 0;

        let aad = pack_chunk_aad(chunk_idx, is_last);
        let pt_chunk = v4_decrypt_gcm(&slot.payload_key, &blob[..to_read], &aad).ok_or_else(|| {
            HoneyCryptError::Integrity("Chunk authentication failed (corrupted or tampered payload)".into())
        })?;

        if let Some(ref mut d) = decomp {
            d.feed_chunk(&pt_chunk, out_stream)?;
        } else {
            total_written += pt_chunk.len() as u64;
            if total_written > slot.orig_plain_len {
                return Err(HoneyCryptError::SizeLimit(
                    "Decrypted output exceeds authenticated plaintext length".into(),
                ));
            }
            out_stream.write_all(&pt_chunk)?;
        }
        chunk_idx += 1;
    }

    if let Some(d) = decomp {
        d.finish(out_stream)?;
    } else if total_written != slot.orig_plain_len {
        return Err(HoneyCryptError::Integrity(
            "Decrypted plaintext length does not match authenticated header".into(),
        ));
    }

    Ok(())
}

pub fn decrypt_v4_file<F>(
    file_path: &Path,
    password: &str,
    output_resolver: Option<F>,
    opts: &DecryptOptions,
) -> Result<DecryptOutcome>
where
    F: FnOnce(&SlotMetadata) -> Option<(PathBuf, bool)>,
{
    let meta = match fs::metadata(file_path) {
        Ok(m) if m.is_file() => m,
        _ => return Ok(DecryptOutcome::NotMatched),
    };
    let file_size = meta.len();
    if file_size > opts.max_file_bytes {
        return Err(HoneyCryptError::SizeLimit(format!(
            "Input file exceeds safety size limit ({} bytes)",
            opts.max_file_bytes
        )));
    }
    if file_size < V4_HEADER_LEN as u64 {
        return Ok(DecryptOutcome::NotMatched);
    }

    let self_destruct_matched: bool = {
        let mut fin = File::open(file_path)?;
        let mut probed = probe_v4_header_at(
            &mut fin,
            0,
            password,
            opts.keyfile_path.as_deref(),
            opts.keyfile_bytes.as_deref(),
            file_size,
            opts.max_plain_bytes,
        )?;

        if probed.is_none() && file_size >= (V4_HEADER_LEN + V4_CARRIER_TABLE_LEN) as u64 {
            if let Some(c_offset) = probe_v4_carrier_footer(
                &mut fin,
                file_size,
                password,
                opts.keyfile_path.as_deref(),
                opts.keyfile_bytes.as_deref(),
            )? {
                probed = probe_v4_header_at(
                    &mut fin,
                    c_offset,
                    password,
                    opts.keyfile_path.as_deref(),
                    opts.keyfile_bytes.as_deref(),
                    file_size,
                    opts.max_plain_bytes,
                )?;
            }
        }

        let slot = match probed {
            Some(s) => s,
            None => return Ok(DecryptOutcome::NotMatched),
        };

        if slot.slot_type == V4_SLOT_TYPE_SELFDESTRUCT {
            true
        } else {
            let carrier_detected = slot.container_offset > 0;
            if let Some(resolver) = output_resolver {
                let slot_meta = SlotMetadata {
                    filename: slot.filename.clone(),
                    is_archive: slot.is_archive,
                    is_compressed: slot.is_compressed,
                    orig_plain_len: slot.orig_plain_len,
                    carrier_detected,
                };
                let (dest_target, can_overwrite) = match resolver(&slot_meta) {
                    Some(v) => v,
                    None => return Ok(DecryptOutcome::Cancelled),
                };

                let dest_abs = if dest_target.is_absolute() {
                    dest_target.clone()
                } else {
                    std::env::current_dir()?.join(&dest_target)
                };
                ensure_no_symlink_components(&dest_abs)?;
                if is_same_file(&dest_abs, file_path) {
                    return Err(HoneyCryptError::InvalidArgument(
                        "Output path cannot overwrite the encrypted vault itself".into(),
                    ));
                }

                if slot.is_archive {
                    let ext_dir = tempfile::Builder::new().prefix("hc_ext_").tempdir()?;
                    let tar_named = tempfile::Builder::new()
                        .prefix("hc_v4_")
                        .suffix(".tar")
                        .tempfile_in(ext_dir.path())?;
                    let (mut tar_file, tar_tmp) =
                        tar_named.keep().map_err(|e| HoneyCryptError::Io(e.error))?;

                    let dec_res = (|| -> Result<()> {
                        stream_decrypt_v4_payload(&mut fin, &slot, &mut tar_file)?;
                        tar_file.flush()?;
                        drop(tar_file);
                        safe_extract_tar(&tar_tmp, &dest_abs, can_overwrite)
                    })();
                    let _ = secure_delete_file(&tar_tmp, 1);
                    dec_res?;
                } else {
                    if !can_overwrite && fs::symlink_metadata(&dest_abs).is_ok() {
                        return Err(HoneyCryptError::AlreadyExists(format!(
                            "Output file already exists: {}",
                            dest_abs.display()
                        )));
                    }
                    let dest_parent = dest_abs.parent().unwrap_or_else(|| Path::new("."));
                    fs::create_dir_all(dest_parent)?;
                    ensure_no_symlink_components(dest_parent)?;

                    let tmp_named = tempfile::Builder::new()
                        .prefix(".hc_dec_")
                        .tempfile_in(dest_parent)?;
                    let (mut tmp_file, tmp_dec) =
                        tmp_named.keep().map_err(|e| HoneyCryptError::Io(e.error))?;

                    let dec_res = (|| -> Result<()> {
                        stream_decrypt_v4_payload(&mut fin, &slot, &mut tmp_file)?;
                        tmp_file.flush()?;
                        tmp_file.sync_all()?;
                        drop(tmp_file);
                        atomic_publish_file(&tmp_dec, &dest_abs, can_overwrite)
                    })();
                    if let Err(e) = dec_res {
                        if tmp_dec.exists() {
                            let _ = secure_delete_file(&tmp_dec, 1);
                        }
                        return Err(e);
                    }
                }

                return Ok(DecryptOutcome::OkFile {
                    format_version: "0x04",
                    filename: slot.filename,
                    is_archive: slot.is_archive,
                    output_path: dest_target,
                    carrier_detected,
                });
            } else {
                if slot.orig_plain_len > opts.max_inmem_bytes {
                    return Err(HoneyCryptError::SizeLimit(format!(
                        "Payload ({} bytes) exceeds in-memory limit ({} bytes); supply output_resolver or --output to stream to disk",
                        slot.orig_plain_len, opts.max_inmem_bytes
                    )));
                }
                let mut buf = Vec::with_capacity(slot.orig_plain_len as usize);
                stream_decrypt_v4_payload(&mut fin, &slot, &mut buf)?;
                return Ok(DecryptOutcome::OkBytes {
                    format_version: "0x04",
                    filename: slot.filename,
                    is_archive: slot.is_archive,
                    data: buf,
                    carrier_detected,
                });
            }
        }
    };

    if self_destruct_matched {
        let wiped = secure_wipe_file(file_path);
        if wiped {
            Ok(DecryptOutcome::Wiped)
        } else {
            Ok(DecryptOutcome::WipeFailed)
        }
    } else {
        Ok(DecryptOutcome::NotMatched)
    }
}
