use std::fs;
use std::io::{self, BufRead, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process;

use clap::Parser;
use honeycrypt_core::{
    decrypt_v4_file, encrypt_v4_standard, unique_nonexistent_path, DecryptOptions, DecryptOutcome,
    EncryptOptions, PayloadInput, V4_DEFAULT_MAX_STREAM_BYTES, V4_MAX_PLAIN_BYTES,
};

fn read_password_prompt(prompt: &str) -> io::Result<String> {
    if io::stdin().is_terminal() {
        rpassword::prompt_password(prompt)
    } else {
        eprint!("{prompt}");
        let _ = io::stderr().flush();
        let mut line = String::new();
        let n = io::stdin().lock().read_line(&mut line)?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "No password provided on stdin",
            ));
        }
        while line.ends_with('\n') || line.ends_with('\r') {
            line.pop();
        }
        Ok(line)
    }
}

#[derive(Parser, Debug)]
#[command(
    name = "honeycrypt-rs",
    about = "HoneyCrypt v1.2 (v0x04 Zero-Leak Vault)"
)]
struct Cli {
    /// Encrypt real + decoy file/folder
    #[arg(long, num_args = 2, value_names = ["REAL", "DECOY"])]
    encrypt: Option<Vec<PathBuf>>,

    /// Decrypt .hcrypt or carrier file
    #[arg(long, value_name = "FILE")]
    decrypt: Option<PathBuf>,

    /// Optional keyfile path
    #[arg(long, value_name = "KEYFILE")]
    keyfile: Option<PathBuf>,

    /// Optional carrier file to append the encrypted container after (not format-aware steganography; comparing against the original carrier reveals the appended region)
    #[arg(long, value_name = "CARRIER")]
    carrier: Option<PathBuf>,

    /// Target padded size in MB
    #[arg(long, default_value_t = 0.0, value_name = "PADDING", allow_negative_numbers = true)]
    padding: f64,

    /// Output file or extraction directory
    #[arg(short, long, value_name = "OUT")]
    output: Option<PathBuf>,

    /// Allow overwriting existing output files or merging/replacing colliding archive members
    #[arg(long)]
    overwrite: bool,

    /// Override max output size limit in MB (default 2048 MB, max 16384 MB)
    #[arg(long, value_name = "MAX_SIZE_MB", allow_negative_numbers = true)]
    max_size_mb: Option<f64>,
}

fn main() {
    let args = Cli::parse();

    if let Some(mb) = args.max_size_mb {
        let max_mb = (V4_MAX_PLAIN_BYTES as f64) / (1024.0 * 1024.0);
        if !mb.is_finite() || mb <= 0.0 || mb > max_mb {
            eprintln!(
                "Error: --max-size-mb must be between 0 (exclusive) and {} MB.",
                V4_MAX_PLAIN_BYTES / (1024 * 1024)
            );
            process::exit(1);
        }
    }

    if let Some(in_path) = args.decrypt {
        if !in_path.is_file() {
            eprintln!("Error: File not found: {}", in_path.display());
            process::exit(1);
        }
        let pw = read_password_prompt("Password: ").unwrap_or_else(|e| {
            eprintln!("Error reading password: {e}");
            process::exit(1);
        });

        let max_plain = match args.max_size_mb {
            Some(mb) => (mb * 1024.0 * 1024.0) as u64,
            None => V4_DEFAULT_MAX_STREAM_BYTES,
        };
        let opts = DecryptOptions {
            keyfile_path: args.keyfile,
            keyfile_bytes: None,
            max_file_bytes: V4_MAX_PLAIN_BYTES,
            max_inmem_bytes: honeycrypt_core::V4_MAX_INMEM_BYTES,
            max_plain_bytes: max_plain,
        };

        let in_abs = fs::canonicalize(&in_path).unwrap_or_else(|_| in_path.clone());
        let default_out_dir = in_abs
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("."));

        let res = decrypt_v4_file(
            &in_path,
            &pw,
            Some(|slot_meta: &honeycrypt_core::SlotMetadata| {
                let target = match &args.output {
                    Some(out) => out.clone(),
                    None => {
                        let name = if slot_meta.filename.is_empty() {
                            if slot_meta.is_archive {
                                "vault"
                            } else {
                                "decrypted.bin"
                            }
                        } else {
                            &slot_meta.filename
                        };
                        unique_nonexistent_path(&default_out_dir, name, slot_meta.is_archive)
                    }
                };
                Some((target, args.overwrite))
            }),
            &opts,
        );

        match res {
            Ok(DecryptOutcome::OkFile {
                format_version,
                output_path,
                ..
            }) => {
                println!("[OK] Decrypted ({format_version}) -> {}", output_path.display());
            }
            Ok(DecryptOutcome::Wiped) => {
                println!(
                    "[OK] Self-destruct completed: vault overwritten and unlinked (best-effort; SSD wear-leveling, journals, snapshots, and backups may retain prior data)."
                );
            }
            Ok(DecryptOutcome::NotMatched) => {
                eprintln!("Error: Invalid password, wrong keyfile, or corrupted file.");
                process::exit(1);
            }
            Ok(DecryptOutcome::WipeFailed) => {
                eprintln!("Error: Self-destruct triggered, but best-effort file removal failed.");
                process::exit(1);
            }
            Ok(DecryptOutcome::Cancelled) | Ok(DecryptOutcome::OkBytes { .. }) => {}
            Err(e) => {
                eprintln!("Error: {e}");
                process::exit(1);
            }
        }
        return;
    }

    if let Some(pair) = args.encrypt {
        let real_p = &pair[0];
        let fake_p = &pair[1];
        let pw = read_password_prompt("Real password: ").unwrap_or_else(|e| {
            eprintln!("Error reading password: {e}");
            process::exit(1);
        });

        let out_p = match args.output {
            Some(o) => o,
            None => {
                let parent = real_p.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
                let base = real_p
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("vault");
                unique_nonexistent_path(parent, &format!("{base}.hcrypt"), false)
            }
        };

        let opts = EncryptOptions {
            padding_target_mb: args.padding,
            selfdestruct_password: None,
            selfdestruct_keyfile_path: None,
            carrier_path: args.carrier,
            allow_overwrite: args.overwrite,
        };

        match encrypt_v4_standard(
            PayloadInput::Path(real_p.clone()),
            PayloadInput::Path(fake_p.clone()),
            &pw,
            &out_p,
            args.keyfile,
            &opts,
        ) {
            Ok(res) => {
                println!(
                    "[OK] v0x04 vault written -> {} ({} bytes)",
                    out_p.display(),
                    res.final_size
                );
                if let Some(fp1) = res.fake_password_1 {
                    println!("     Decoy password 1: {fp1}");
                }
                if let Some(fp2) = res.fake_password_2 {
                    println!("     Decoy password 2: {fp2}");
                }
            }
            Err(e) => {
                eprintln!("Error: {e}");
                process::exit(1);
            }
        }
        return;
    }

    eprintln!("Use --encrypt REAL DECOY or --decrypt FILE (run with --help for options).");
    process::exit(2);
}
