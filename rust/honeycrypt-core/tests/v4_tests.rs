use std::fs::{self, File};
use std::io::{Cursor, Read};

use honeycrypt_core::archive::{safe_extract_tar, truncate_utf8};
use honeycrypt_core::compress::BoundedZlibDecompressor;
use honeycrypt_core::crypto::{
    atomic_publish_file, derive_v4_master_key, derive_v4_slot_header_key,
    ensure_no_symlink_components, v4_decrypt_gcm, v4_encrypt_gcm,
};
use honeycrypt_core::error::HoneyCryptError;
use honeycrypt_core::format::{
    PlainSlotHeader, V4_HEADER_LEN, V4_MAX_NAME_LEN, V4_MAX_SLOTS, V4_SALT_LEN, V4_SLOT_ENC_LEN,
};
use honeycrypt_core::{
    decrypt_v4_file, encrypt_v4_container, encrypt_v4_standard, DecryptOptions, DecryptOutcome,
    EncryptOptions, PayloadInput, PayloadSpec, SlotMetadata,
};
use rand::RngCore;
use tempfile::TempDir;

#[test]
fn test_v4_standard_zero_leak_and_decrypt() {
    let tmp = TempDir::new().unwrap();
    let real_file = tmp.path().join("super_secret_blueprint.pdf");
    let decoy_file = tmp.path().join("grocery_list.txt");
    let real_data = b"%PDF-1.7 SECRET BLUEPRINT DATA ".repeat(50);
    let decoy_data = b"milk, eggs, bread\n".repeat(20);
    fs::write(&real_file, &real_data).unwrap();
    fs::write(&decoy_file, &decoy_data).unwrap();

    let vault_path = tmp.path().join("vault.hcrypt");
    let opts = EncryptOptions {
        padding_target_mb: 0.25,
        selfdestruct_password: Some("PanicWipe!Password".into()),
        ..Default::default()
    };
    let res = encrypt_v4_standard(
        PayloadInput::Path(real_file),
        PayloadInput::Path(decoy_file),
        "RealStrongPass!2026",
        &vault_path,
        None,
        &opts,
    )
    .unwrap();

    let raw_vault = fs::read(&vault_path).unwrap();
    assert_eq!(res.format_version, "0x04");
    assert!(raw_vault.len() >= (0.25 * 1024.0 * 1024.0) as usize);

    // Zero plaintext metadata leaks
    assert!(!raw_vault.windows(4).any(|w| w == b"HC4S"));
    assert!(!raw_vault.windows(8).any(|w| w == b"HC4CARR!"));
    assert!(!raw_vault.windows(22).any(|w| w == b"super_secret_blueprint"));
    assert!(!raw_vault.windows(12).any(|w| w == b"grocery_list"));
    assert!(!raw_vault.windows(4).any(|w| w == b".pdf"));

    let dec_opts = DecryptOptions::default();
    match decrypt_v4_file::<fn(&_) -> _>(&vault_path, "RealStrongPass!2026", None, &dec_opts).unwrap() {
        DecryptOutcome::OkBytes {
            filename, data, ..
        } => {
            assert_eq!(filename, "super_secret_blueprint.pdf");
            assert_eq!(data, real_data);
        }
        other => panic!("unexpected outcome: {other:?}"),
    }

    for fp in [res.fake_password_1.unwrap(), res.fake_password_2.unwrap()] {
        match decrypt_v4_file::<fn(&_) -> _>(&vault_path, &fp, None, &dec_opts).unwrap() {
            DecryptOutcome::OkBytes {
                filename, data, ..
            } => {
                assert_eq!(filename, "grocery_list.txt");
                assert_eq!(data, decoy_data);
            }
            other => panic!("unexpected decoy outcome: {other:?}"),
        }
    }

    assert!(matches!(
        decrypt_v4_file::<fn(&_) -> _>(&vault_path, "wrong-password", None, &dec_opts).unwrap(),
        DecryptOutcome::NotMatched
    ));

    assert!(matches!(
        decrypt_v4_file::<fn(&_) -> _>(&vault_path, "PanicWipe!Password", None, &dec_opts).unwrap(),
        DecryptOutcome::Wiped
    ));
    assert!(!vault_path.exists());
}

#[test]
fn test_v4_multi_vault_max_slots_and_keyfile() {
    let tmp = TempDir::new().unwrap();
    let kf_real = tmp.path().join("usb.key");
    let kf_wrong = tmp.path().join("other.key");
    let mut k1 = vec![0u8; 4096];
    let mut k2 = vec![0u8; 4096];
    rand::rngs::OsRng.fill_bytes(&mut k1);
    rand::rngs::OsRng.fill_bytes(&mut k2);
    fs::write(&kf_real, &k1).unwrap();
    fs::write(&kf_wrong, &k2).unwrap();

    let mut specs = Vec::new();
    let mut expected = Vec::new();
    for i in 0..7 {
        let p = tmp.path().join(format!("item_{i}.txt"));
        let mut content = format!("Payload content for slot {i}: ").into_bytes();
        let mut r = vec![0u8; 256];
        rand::rngs::OsRng.fill_bytes(&mut r);
        content.extend_from_slice(&r);
        fs::write(&p, &content).unwrap();

        let pw = format!("SlotPassword#{i}_Secret");
        let kf = if i == 0 { Some(kf_real.clone()) } else { None };
        specs.push(PayloadSpec {
            input: PayloadInput::Path(p),
            password: pw.clone(),
            keyfile_path: kf,
            keyfile_bytes: None,
        });
        expected.push((pw, format!("item_{i}.txt"), content));
    }

    let vault_path = tmp.path().join("multi8.hcrypt");
    let opts = EncryptOptions {
        selfdestruct_password: Some("DestroyAllSlotsNow!".into()),
        ..Default::default()
    };
    encrypt_v4_container(&vault_path, &specs, &opts).unwrap();

    // Slot 0 requires both password AND keyfile
    assert!(matches!(
        decrypt_v4_file::<fn(&_) -> _>(&vault_path, &expected[0].0, None, &DecryptOptions::default())
            .unwrap(),
        DecryptOutcome::NotMatched
    ));
    assert!(matches!(
        decrypt_v4_file::<fn(&_) -> _>(
            &vault_path,
            &expected[0].0,
            None,
            &DecryptOptions {
                keyfile_path: Some(kf_wrong),
                ..Default::default()
            }
        )
        .unwrap(),
        DecryptOutcome::NotMatched
    ));
    match decrypt_v4_file::<fn(&_) -> _>(
        &vault_path,
        &expected[0].0,
        None,
        &DecryptOptions {
            keyfile_path: Some(kf_real),
            ..Default::default()
        },
    )
    .unwrap()
    {
        DecryptOutcome::OkBytes {
            filename, data, ..
        } => {
            assert_eq!(filename, expected[0].1);
            assert_eq!(data, expected[0].2);
        }
        other => panic!("unexpected: {other:?}"),
    }

    for (pw, fname, content) in &expected[1..] {
        match decrypt_v4_file::<fn(&_) -> _>(&vault_path, pw, None, &DecryptOptions::default())
            .unwrap()
        {
            DecryptOutcome::OkBytes {
                filename, data, ..
            } => {
                assert_eq!(&filename, fname);
                assert_eq!(&data, content);
            }
            other => panic!("unexpected: {other:?}"),
        }
    }
}

#[test]
fn test_v4_streaming_multichunk_empty_and_tamper() {
    let tmp = TempDir::new().unwrap();
    let big_file = tmp.path().join("large_incompressible.bin");
    let empty_file = tmp.path().join("empty.txt");
    let mut big_data = vec![0u8; 300_000];
    rand::rngs::OsRng.fill_bytes(&mut big_data);
    fs::write(&big_file, &big_data).unwrap();
    fs::write(&empty_file, b"").unwrap();

    let vault_path = tmp.path().join("stream.hcrypt");
    let specs = vec![
        PayloadSpec {
            input: PayloadInput::Path(big_file),
            password: "BigPassword123!".into(),
            keyfile_path: None,
            keyfile_bytes: None,
        },
        PayloadSpec {
            input: PayloadInput::Path(empty_file),
            password: "EmptyPassword123!".into(),
            keyfile_path: None,
            keyfile_bytes: None,
        },
    ];
    encrypt_v4_container(&vault_path, &specs, &EncryptOptions::default()).unwrap();

    let out_big = tmp.path().join("out_big.bin");
    match decrypt_v4_file(
        &vault_path,
        "BigPassword123!",
        Some(|_: &SlotMetadata| Some((out_big.clone(), false))),
        &DecryptOptions::default(),
    )
    .unwrap()
    {
        DecryptOutcome::OkFile { .. } => {
            assert_eq!(fs::read(&out_big).unwrap(), big_data);
        }
        other => panic!("unexpected: {other:?}"),
    }

    match decrypt_v4_file::<fn(&_) -> _>(
        &vault_path,
        "EmptyPassword123!",
        None,
        &DecryptOptions::default(),
    )
    .unwrap()
    {
        DecryptOutcome::OkBytes { data, .. } => assert!(data.is_empty()),
        other => panic!("unexpected: {other:?}"),
    }

    // Locate BigPassword123! payload offset via header and flip a byte inside its last chunk
    let mut raw = fs::read(&vault_path).unwrap();
    let salt = &raw[..V4_SALT_LEN];
    let mk = derive_v4_master_key("BigPassword123!", salt, None, None).unwrap();
    let mut tamper_pos = None;
    for s_idx in 0..V4_MAX_SLOTS {
        let start = V4_SALT_LEN + s_idx * V4_SLOT_ENC_LEN;
        let hk = derive_v4_slot_header_key(&mk, s_idx as u8).unwrap();
        let aad = [b"HCRYPT4-SLOT".as_slice(), &[s_idx as u8]].concat();
        if let Some(pt) = v4_decrypt_gcm(&hk, &raw[start..start + V4_SLOT_ENC_LEN], &aad) {
            let slot = PlainSlotHeader::from_bytes(&pt).unwrap();
            tamper_pos = Some(V4_HEADER_LEN + slot.data_offset as usize + slot.cipher_len as usize - 20);
            break;
        }
    }
    raw[tamper_pos.unwrap()] ^= 0xFF;
    fs::write(&vault_path, &raw).unwrap();

    let preserved = tmp.path().join("preserved.bin");
    fs::write(&preserved, b"DO_NOT_OVERWRITE").unwrap();
    let err = decrypt_v4_file(
        &vault_path,
        "BigPassword123!",
        Some(|_: &SlotMetadata| Some((preserved.clone(), true))),
        &DecryptOptions::default(),
    )
    .unwrap_err();
    assert!(matches!(err, HoneyCryptError::Integrity(_)));
    assert_eq!(fs::read(&preserved).unwrap(), b"DO_NOT_OVERWRITE");
}

#[test]
fn test_v4_folder_vault_and_tar_safety() {
    let tmp = TempDir::new().unwrap();
    let secret_dir = tmp.path().join("my_secret_folder");
    fs::create_dir_all(secret_dir.join("nested")).unwrap();
    fs::write(secret_dir.join("readme.txt"), "top secret notes").unwrap();
    fs::write(secret_dir.join("nested").join("key.bin"), b"\x01\x02\x03\x04".repeat(100)).unwrap();

    let decoy_dir = tmp.path().join("vacation_photos");
    fs::create_dir_all(&decoy_dir).unwrap();
    fs::write(decoy_dir.join("notes.txt"), "beach itinerary").unwrap();

    let vault_path = tmp.path().join("folder_vault.hcrypt");
    encrypt_v4_standard(
        PayloadInput::Path(secret_dir),
        PayloadInput::Path(decoy_dir),
        "FolderPass#99",
        &vault_path,
        None,
        &EncryptOptions::default(),
    )
    .unwrap();

    let extract_dest = tmp.path().join("restored");
    match decrypt_v4_file(
        &vault_path,
        "FolderPass#99",
        Some(|_: &SlotMetadata| Some((extract_dest.clone(), false))),
        &DecryptOptions::default(),
    )
    .unwrap()
    {
        DecryptOutcome::OkFile { is_archive, .. } => assert!(is_archive),
        other => panic!("unexpected: {other:?}"),
    }

    assert_eq!(
        fs::read_to_string(extract_dest.join("my_secret_folder").join("readme.txt")).unwrap(),
        "top secret notes"
    );
    assert_eq!(
        fs::read(extract_dest.join("my_secret_folder").join("nested").join("key.bin")).unwrap(),
        b"\x01\x02\x03\x04".repeat(100)
    );

    // Extracting again into existing dest with allow_overwrite=false must fail
    let err = decrypt_v4_file(
        &vault_path,
        "FolderPass#99",
        Some(|_: &SlotMetadata| Some((extract_dest.clone(), false))),
        &DecryptOptions::default(),
    )
    .unwrap_err();
    assert!(matches!(err, HoneyCryptError::AlreadyExists(_)));

    // Duplicate tar member rejection
    let dup_tar = tmp.path().join("dup.tar");
    {
        let f = File::create(&dup_tar).unwrap();
        let mut b = tar::Builder::new(f);
        for content in [b"first".as_slice(), b"second".as_slice()] {
            let mut hdr = tar::Header::new_gnu();
            hdr.set_size(content.len() as u64);
            hdr.set_mode(0o644);
            hdr.set_cksum();
            b.append_data(&mut hdr, "folder/same.txt", content).unwrap();
        }
        b.finish().unwrap();
    }
    assert!(matches!(
        safe_extract_tar(&dup_tar, &tmp.path().join("out_dup"), false),
        Err(HoneyCryptError::UnsafePath(_))
    ));
}

#[test]
fn test_v4_carrier_with_keyfile_selfdestruct_and_limits() {
    let tmp = TempDir::new().unwrap();
    let carrier = tmp.path().join("cover.png");
    let mut carrier_bytes = b"\x89PNG\r\n\x1a\n".to_vec();
    let mut mid = vec![0u8; 4096];
    rand::rngs::OsRng.fill_bytes(&mut mid);
    carrier_bytes.extend_from_slice(&mid);
    carrier_bytes.extend_from_slice(b"IEND\xaeB`\x82");
    fs::write(&carrier, &carrier_bytes).unwrap();

    let real_file = tmp.path().join("wallet.json");
    let decoy_file = tmp.path().join("todo.txt");
    let sd_key = tmp.path().join("panic.key");
    let wrong_key = tmp.path().join("wrong.key");
    fs::write(&real_file, b"{\"seed\":\"correct horse battery staple\"}").unwrap();
    fs::write(&decoy_file, b"buy coffee").unwrap();
    fs::write(&sd_key, b"PANIC_KEYFILE_BYTES_123456").unwrap();
    fs::write(&wrong_key, b"WRONG_KEYFILE_BYTES_654321").unwrap();

    let disguised = tmp.path().join("family_photo.png");
    let opts = EncryptOptions {
        selfdestruct_password: Some("CarrierWipePass!".into()),
        selfdestruct_keyfile_path: Some(sd_key.clone()),
        carrier_path: Some(carrier),
        ..Default::default()
    };
    let res = encrypt_v4_standard(
        PayloadInput::Path(real_file),
        PayloadInput::Path(decoy_file),
        "CarrierRealPass!",
        &disguised,
        None,
        &opts,
    )
    .unwrap();

    let raw = fs::read(&disguised).unwrap();
    assert!(raw.starts_with(&carrier_bytes));
    assert!(!raw.windows(4).any(|w| w == b"HC4S"));
    assert!(!raw.windows(8).any(|w| w == b"HC4CARR!"));

    match decrypt_v4_file::<fn(&_) -> _>(&disguised, "CarrierRealPass!", None, &DecryptOptions::default())
        .unwrap()
    {
        DecryptOutcome::OkBytes {
            filename,
            data,
            carrier_detected,
            ..
        } => {
            assert!(carrier_detected);
            assert_eq!(filename, "wallet.json");
            assert_eq!(data, b"{\"seed\":\"correct horse battery staple\"}");
        }
        other => panic!("unexpected: {other:?}"),
    }

    // Decoy works through carrier
    match decrypt_v4_file::<fn(&_) -> _>(
        &disguised,
        res.fake_password_1.as_deref().unwrap(),
        None,
        &DecryptOptions::default(),
    )
    .unwrap()
    {
        DecryptOutcome::OkBytes {
            filename,
            data,
            carrier_detected,
            ..
        } => {
            assert!(carrier_detected);
            assert_eq!(filename, "todo.txt");
            assert_eq!(data, b"buy coffee");
        }
        other => panic!("unexpected: {other:?}"),
    }

    // Wrong or missing keyfile must NOT wipe carrier
    assert!(matches!(
        decrypt_v4_file::<fn(&_) -> _>(&disguised, "CarrierWipePass!", None, &DecryptOptions::default())
            .unwrap(),
        DecryptOutcome::NotMatched
    ));
    assert!(matches!(
        decrypt_v4_file::<fn(&_) -> _>(
            &disguised,
            "CarrierWipePass!",
            None,
            &DecryptOptions {
                keyfile_path: Some(wrong_key),
                ..Default::default()
            }
        )
        .unwrap(),
        DecryptOutcome::NotMatched
    ));
    assert!(disguised.exists());

    // Exact self-destruct password + keyfile wipes carrier
    assert!(matches!(
        decrypt_v4_file::<fn(&_) -> _>(
            &disguised,
            "CarrierWipePass!",
            None,
            &DecryptOptions {
                keyfile_path: Some(sd_key),
                ..Default::default()
            }
        )
        .unwrap(),
        DecryptOutcome::Wiped
    ));
    assert!(!disguised.exists());
}

#[test]
fn test_keyfile_empty_overwrite_utf8_and_bounded_decompression() {
    let tmp = TempDir::new().unwrap();
    let real_file = tmp.path().join("秘密🔐_".repeat(20) + ".txt");
    let decoy_file = tmp.path().join("decoy.txt");
    let empty_kf = tmp.path().join("empty.key");
    fs::write(&real_file, b"A".repeat(100_000)).unwrap();
    fs::write(&decoy_file, b"decoy").unwrap();
    fs::write(&empty_kf, b"").unwrap();

    // Empty keyfile rejected on encrypt
    assert!(matches!(
        encrypt_v4_standard(
            PayloadInput::Path(real_file.clone()),
            PayloadInput::Path(decoy_file.clone()),
            "Utf8Pass!",
            &tmp.path().join("bad.hcrypt"),
            Some(empty_kf.clone()),
            &EncryptOptions::default(),
        ),
        Err(HoneyCryptError::InvalidArgument(_))
    ));

    let vault = tmp.path().join("utf8_comp.hcrypt");
    encrypt_v4_standard(
        PayloadInput::Path(real_file.clone()),
        PayloadInput::Path(decoy_file.clone()),
        "Utf8Pass!",
        &vault,
        None,
        &EncryptOptions::default(),
    )
    .unwrap();

    // Existing vault rejected when allow_overwrite=false
    assert!(matches!(
        encrypt_v4_standard(
            PayloadInput::Path(real_file.clone()),
            PayloadInput::Path(decoy_file),
            "Utf8Pass!",
            &vault,
            None,
            &EncryptOptions::default(),
        ),
        Err(HoneyCryptError::AlreadyExists(_))
    ));

    // Password-only vault must NOT unlock with 0-byte keyfile
    assert!(matches!(
        decrypt_v4_file::<fn(&_) -> _>(
            &vault,
            "Utf8Pass!",
            None,
            &DecryptOptions {
                keyfile_path: Some(empty_kf),
                ..Default::default()
            }
        )
        .unwrap(),
        DecryptOutcome::NotMatched
    ));

    // Decrypt checks UTF-8 boundary truncation & max_inmem_bytes limit
    assert!(matches!(
        decrypt_v4_file::<fn(&_) -> _>(
            &vault,
            "Utf8Pass!",
            None,
            &DecryptOptions {
                max_inmem_bytes: 512,
                ..Default::default()
            }
        ),
        Err(HoneyCryptError::SizeLimit(_))
    ));

    match decrypt_v4_file::<fn(&_) -> _>(&vault, "Utf8Pass!", None, &DecryptOptions::default())
        .unwrap()
    {
        DecryptOutcome::OkBytes {
            filename, data, ..
        } => {
            assert!(filename.len() <= V4_MAX_NAME_LEN);
            assert!(!filename.contains('\u{FFFD}'));
            assert_eq!(data, vec![b'A'; 100_000]);
        }
        other => panic!("unexpected: {other:?}"),
    }

    // Direct BoundedZlibDecompressor halts expansion beyond expected_plain_len
    let mut comp_bytes = Vec::new();
    {
        let raw_a = b"A".repeat(100_000);
        let mut enc = flate2::read::ZlibEncoder::new(&raw_a[..], flate2::Compression::new(9));
        enc.read_to_end(&mut comp_bytes).unwrap();
    }
    let mut decomp = BoundedZlibDecompressor::new(64);
    let mut out = Cursor::new(Vec::new());
    let err = decomp.feed_chunk(&comp_bytes, &mut out).unwrap_err();
    assert!(matches!(err, HoneyCryptError::SizeLimit(_)));
    assert!(out.into_inner().len() <= 64);

    // Noncanonical chunk framing in header rejected before reading payload
    let mut raw = fs::read(&vault).unwrap();
    let salt = raw[..V4_SALT_LEN].to_vec();
    let mk = derive_v4_master_key("Utf8Pass!", &salt, None, None).unwrap();
    for s_idx in 0..V4_MAX_SLOTS {
        let start = V4_SALT_LEN + s_idx * V4_SLOT_ENC_LEN;
        let hk = derive_v4_slot_header_key(&mk, s_idx as u8).unwrap();
        let aad = [b"HCRYPT4-SLOT".as_slice(), &[s_idx as u8]].concat();
        if let Some(pt) = v4_decrypt_gcm(&hk, &raw[start..start + V4_SLOT_ENC_LEN], &aad) {
            let mut slot = PlainSlotHeader::from_bytes(&pt).unwrap();
            slot.cipher_len += 1;
            let bad_hdr = v4_encrypt_gcm(&hk, &slot.to_bytes(), &aad).unwrap();
            raw[start..start + V4_SLOT_ENC_LEN].copy_from_slice(&bad_hdr);
            break;
        }
    }
    fs::write(&vault, &raw).unwrap();
    assert!(matches!(
        decrypt_v4_file::<fn(&_) -> _>(&vault, "Utf8Pass!", None, &DecryptOptions::default()),
        Err(HoneyCryptError::Integrity(_))
    ));

    // atomic_publish_file no-clobber
    let src_tmp = tmp.path().join("tmp.bin");
    let existing = tmp.path().join("existing.bin");
    fs::write(&src_tmp, b"NEW").unwrap();
    fs::write(&existing, b"OLD").unwrap();
    assert!(matches!(
        atomic_publish_file(&src_tmp, &existing, false),
        Err(HoneyCryptError::AlreadyExists(_))
    ));
    assert_eq!(fs::read(&existing).unwrap(), b"OLD");
    let _ = truncate_utf8("秘密🔐", 5);
    let _ = ensure_no_symlink_components(&existing);
}

#[test]
fn test_v4_standard_decoy_requires_same_keyfile() {
    let tmp = TempDir::new().unwrap();
    let real_file = tmp.path().join("real.txt");
    let decoy_file = tmp.path().join("decoy.txt");
    let kf_real = tmp.path().join("2fa.jpg");
    let kf_wrong = tmp.path().join("other.jpg");
    fs::write(&real_file, b"real private secrets").unwrap();
    fs::write(&decoy_file, b"boring decoy notes").unwrap();
    fs::write(&kf_real, b"JPEG-2FA-BYTES-REAL").unwrap();
    fs::write(&kf_wrong, b"JPEG-2FA-BYTES-WRONG").unwrap();

    let vault = tmp.path().join("with_2fa.hcrypt");
    let res = encrypt_v4_standard(
        PayloadInput::Path(real_file),
        PayloadInput::Path(decoy_file),
        "RealStrongPass#2FA",
        &vault,
        Some(kf_real.clone()),
        &EncryptOptions::default(),
    )
    .unwrap();

    // Real slot requires 2FA keyfile
    assert!(matches!(
        decrypt_v4_file::<fn(&_) -> _>(&vault, "RealStrongPass#2FA", None, &DecryptOptions::default()).unwrap(),
        DecryptOutcome::NotMatched
    ));
    assert!(matches!(
        decrypt_v4_file::<fn(&_) -> _>(
            &vault,
            "RealStrongPass#2FA",
            None,
            &DecryptOptions {
                keyfile_path: Some(kf_wrong.clone()),
                ..Default::default()
            }
        )
        .unwrap(),
        DecryptOutcome::NotMatched
    ));
    match decrypt_v4_file::<fn(&_) -> _>(
        &vault,
        "RealStrongPass#2FA",
        None,
        &DecryptOptions {
            keyfile_path: Some(kf_real.clone()),
            ..Default::default()
        },
    )
    .unwrap()
    {
        DecryptOutcome::OkBytes { data, .. } => assert_eq!(data, b"real private secrets"),
        other => panic!("unexpected: {other:?}"),
    }

    // Both CSPRNG decoy slots MUST also require the exact same 2FA keyfile
    for decoy_pw in [
        res.fake_password_1.as_deref().unwrap(),
        res.fake_password_2.as_deref().unwrap(),
    ] {
        assert!(matches!(
            decrypt_v4_file::<fn(&_) -> _>(&vault, decoy_pw, None, &DecryptOptions::default()).unwrap(),
            DecryptOutcome::NotMatched
        ));
        assert!(matches!(
            decrypt_v4_file::<fn(&_) -> _>(
                &vault,
                decoy_pw,
                None,
                &DecryptOptions {
                    keyfile_path: Some(kf_wrong.clone()),
                    ..Default::default()
                }
            )
            .unwrap(),
            DecryptOutcome::NotMatched
        ));
        match decrypt_v4_file::<fn(&_) -> _>(
            &vault,
            decoy_pw,
            None,
            &DecryptOptions {
                keyfile_path: Some(kf_real.clone()),
                ..Default::default()
            },
        )
        .unwrap()
        {
            DecryptOutcome::OkBytes { filename, data, .. } => {
                assert_eq!(filename, "decoy.txt");
                assert_eq!(data, b"boring decoy notes");
            }
            other => panic!("unexpected decoy outcome: {other:?}"),
        }
    }
}
