#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod theme;

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver, Sender};
use std::thread;

use eframe::egui::{
    self, Align, Align2, FontId, Frame, Margin, Rounding, ScrollArea, Stroke, Vec2,
};
use honeycrypt_core::{
    decrypt_v4_file, encrypt_v4_container, encrypt_v4_standard, unique_nonexistent_path,
    wipe_source_files_checked, DecryptOptions, DecryptOutcome, EncryptOptions, EncryptResult,
    PayloadInput, PayloadSpec, SlotMetadata, V4_MAX_SLOTS,
};

use theme::{
    apply_design_system, apply_window_backdrop, ensure_no_native_caption, glass_card,
    glass_subcard, glass_toggle, handle_window_resize_edges, paint_window_shell,
    password_input_with_strength, path_drop_zone, render_custom_title_bar, segmented_tabs,
    status_progress_area, themed_button, themed_text_input, BackdropKind, ButtonVariant,
    BORDER_GLASS, CONTROL_HEIGHT, FONT_SIZE_BODY, FONT_SIZE_HINT, FONT_SIZE_SECTION,
    FONT_SIZE_TITLE, RADIUS_LG, RADIUS_MD, RADIUS_SM, SEMANTIC_DANGER, SEMANTIC_DANGER_SOFT,
    SEMANTIC_SUCCESS, SEMANTIC_WARNING, SPACE_1, SPACE_2, SPACE_3, SURFACE_INPUT, SURFACE_MODAL,
    SURFACE_MODAL_SCRIM, TEXT_PRIMARY, TEXT_SECONDARY,
};

#[derive(Clone, Copy, PartialEq, Eq)]
enum ActiveTab {
    Standard,
    MultiDecoy,
    Decrypt,
}

#[derive(Default)]
struct AdvancedOptionsState {
    sd_enabled: bool,
    sd_password: String,
    sd_confirm: String,
    sd_pw_visible: bool,
    sd_confirm_visible: bool,
    sd_keyfile: Option<PathBuf>,

    padding_enabled: bool,
    padding_mb_text: String,

    carrier_path: Option<PathBuf>,
}

struct DecoyEntryState {
    id: usize,
    path: Option<PathBuf>,
    keyfile: Option<PathBuf>,
    password: String,
    pw_visible: bool,
}

#[derive(Default)]
struct StandardTabState {
    real_path: Option<PathBuf>,
    decoy_path: Option<PathBuf>,
    password: String,
    confirm: String,
    pw_visible: bool,
    confirm_visible: bool,
    keyfile: Option<PathBuf>,
    adv: AdvancedOptionsState,
}

struct MultiTabState {
    real_path: Option<PathBuf>,
    password: String,
    confirm: String,
    pw_visible: bool,
    confirm_visible: bool,
    keyfile: Option<PathBuf>,
    decoys: Vec<DecoyEntryState>,
    next_decoy_id: usize,
    adv: AdvancedOptionsState,
}

impl Default for MultiTabState {
    fn default() -> Self {
        Self {
            real_path: None,
            password: String::new(),
            confirm: String::new(),
            pw_visible: false,
            confirm_visible: false,
            keyfile: None,
            decoys: Vec::new(),
            next_decoy_id: 1,
            adv: AdvancedOptionsState::default(),
        }
    }
}

#[derive(Default)]
struct DecryptTabState {
    vault_path: Option<PathBuf>,
    password: String,
    pw_visible: bool,
    keyfile: Option<PathBuf>,
}

enum WorkerMsg {
    EncryptDone {
        result: honeycrypt_core::Result<EncryptResult>,
        output_path: PathBuf,
        source_files: Vec<PathBuf>,
        is_standard: bool,
        used_keyfile: bool,
    },
    ResolveDecryptOutput {
        meta: SlotMetadata,
        reply: Sender<Option<(PathBuf, bool)>>,
    },
    DecryptDone(honeycrypt_core::Result<DecryptOutcome>),
}

enum ActiveModal {
    Message {
        title: String,
        body: String,
        is_error: bool,
    },
    EncryptComplete {
        summary: String,
        fake_passwords: Option<(String, String)>,
        output_path: PathBuf,
        source_files: Vec<PathBuf>,
    },
    ConfirmEncryptOverwrite {
        target: PathBuf,
        on_confirm: PendingEncryptJob,
    },
    ConfirmDecryptOverwrite {
        target: PathBuf,
        reply: Option<Sender<Option<(PathBuf, bool)>>>,
    },
}

#[derive(Clone)]
enum PendingEncryptJob {
    Standard {
        real_path: PathBuf,
        decoy_path: PathBuf,
        password: String,
        real_keyfile: Option<PathBuf>,
        opts: EncryptOptions,
    },
    Multi {
        specs: Vec<PayloadSpec>,
        source_files: Vec<PathBuf>,
        opts: EncryptOptions,
    },
}

struct HoneyCryptGuiApp {
    tab: ActiveTab,
    std_tab: StandardTabState,
    multi_tab: MultiTabState,
    dec_tab: DecryptTabState,

    busy: bool,
    progress: f32,
    status_text: String,
    status_is_error: bool,
    toast: Option<(String, f64)>,

    worker_rx: Option<Receiver<WorkerMsg>>,
    modal: Option<ActiveModal>,
    copied_hint: Option<String>,
    backdrop: BackdropKind,
}

impl Default for HoneyCryptGuiApp {
    fn default() -> Self {
        Self {
            tab: ActiveTab::Standard,
            std_tab: StandardTabState::default(),
            multi_tab: MultiTabState::default(),
            dec_tab: DecryptTabState::default(),
            busy: false,
            progress: 0.0,
            status_text: "Ready".to_string(),
            status_is_error: false,
            toast: None,
            worker_rx: None,
            modal: None,
            copied_hint: None,
            backdrop: BackdropKind::Fallback,
        }
    }
}

impl HoneyCryptGuiApp {
    fn push_toast(&mut self, ctx: &egui::Context, msg: impl Into<String>) {
        let now = ctx.input(|i| i.time);
        self.toast = Some((msg.into(), now + 3.2));
    }

    fn show_error(&mut self, msg: impl Into<String>) {
        let text = msg.into();
        self.status_is_error = true;
        self.status_text = "Error".to_string();
        self.modal = Some(ActiveModal::Message {
            title: "Error".to_string(),
            body: text,
            is_error: true,
        });
    }

    fn show_success(&mut self, msg: impl Into<String>) {
        self.status_is_error = false;
        self.modal = Some(ActiveModal::Message {
            title: "Success".to_string(),
            body: msg.into(),
            is_error: false,
        });
    }

    fn validate_advanced(
        adv: &AdvancedOptionsState,
        main_pw: &str,
        main_kf: Option<&PathBuf>,
    ) -> Result<EncryptOptions, String> {
        let mut sd_pw = None;
        let mut sd_kf = None;
        if adv.sd_enabled {
            if adv.sd_password.is_empty() {
                return Err("Self-destruct password cannot be empty".into());
            }
            if adv.sd_password != adv.sd_confirm {
                return Err("Self-destruct passwords do not match".into());
            }
            if adv.sd_password == main_pw && adv.sd_keyfile.as_ref() == main_kf {
                return Err(
                    "Self-destruct credential must differ from main password/keyfile".into(),
                );
            }
            sd_pw = Some(adv.sd_password.clone());
            sd_kf = adv.sd_keyfile.clone();
        }

        let mut padding_mb = 0.0f64;
        if adv.padding_enabled {
            let trimmed = adv.padding_mb_text.trim();
            let val: f64 = if trimmed.is_empty() {
                0.0
            } else {
                trimmed
                    .parse()
                    .map_err(|_| "Invalid padding size (must be a number in MB)".to_string())?
            };
            if !val.is_finite() || val < 0.0 {
                return Err("Padding size must be positive".into());
            }
            padding_mb = val;
        }

        Ok(EncryptOptions {
            padding_target_mb: padding_mb,
            selfdestruct_password: sd_pw,
            selfdestruct_keyfile_path: sd_kf,
            carrier_path: adv.carrier_path.clone(),
            allow_overwrite: false,
        })
    }

    fn pick_save_vault_path(carrier_path: Option<&Path>) -> Option<PathBuf> {
        let mut dlg = rfd::FileDialog::new().set_title("Save Encrypted Vault");
        if let Some(car) = carrier_path {
            let ext = car.extension().and_then(|s| s.to_str()).unwrap_or("bin");
            let base = car.file_name().and_then(|s| s.to_str()).unwrap_or("carrier");
            dlg = dlg
                .set_file_name(format!("disguised_{base}"))
                .add_filter("Carrier", &[ext])
                .add_filter("All Files", &["*"]);
        } else {
            dlg = dlg
                .set_file_name("vault.hcrypt")
                .add_filter("HoneyCrypt Vault", &["hcrypt"])
                .add_filter("All Files", &["*"]);
        }
        dlg.save_file()
    }

    fn spawn_encrypt_worker(
        &mut self,
        ctx: &egui::Context,
        output_path: PathBuf,
        job: PendingEncryptJob,
    ) {
        self.busy = true;
        self.status_is_error = false;
        self.progress = 0.2;
        self.status_text = "Compressing & encrypting vault (v0x04)...".to_string();

        let (tx, rx) = mpsc::channel();
        self.worker_rx = Some(rx);
        let ctx_clone = ctx.clone();

        thread::spawn(move || {
            let msg = match job {
                PendingEncryptJob::Standard {
                    real_path,
                    decoy_path,
                    password,
                    real_keyfile,
                    opts,
                } => {
                    let used_keyfile = real_keyfile.is_some();
                    let result = encrypt_v4_standard(
                        PayloadInput::Path(real_path.clone()),
                        PayloadInput::Path(decoy_path.clone()),
                        &password,
                        &output_path,
                        real_keyfile,
                        &opts,
                    );
                    WorkerMsg::EncryptDone {
                        result,
                        output_path,
                        source_files: vec![real_path, decoy_path],
                        is_standard: true,
                        used_keyfile,
                    }
                }
                PendingEncryptJob::Multi {
                    specs,
                    source_files,
                    opts,
                } => {
                    let used_keyfile = specs.first().and_then(|s| s.keyfile_path.as_ref()).is_some();
                    let result = encrypt_v4_container(&output_path, &specs, &opts);
                    WorkerMsg::EncryptDone {
                        result,
                        output_path,
                        source_files,
                        is_standard: false,
                        used_keyfile,
                    }
                }
            };
            let _ = tx.send(msg);
            ctx_clone.request_repaint();
        });
    }

    fn start_standard_encrypt(&mut self, ctx: &egui::Context) {
        let Some(real_path) = self.std_tab.real_path.clone() else {
            self.show_error("Please select a real file or folder.");
            return;
        };
        let Some(decoy_path) = self.std_tab.decoy_path.clone() else {
            self.show_error("Please select a decoy file or folder.");
            return;
        };
        if self.std_tab.password.is_empty() {
            self.show_error("Password cannot be empty.");
            return;
        }
        if self.std_tab.password != self.std_tab.confirm {
            self.show_error("Passwords do not match.");
            return;
        }

        let opts = match Self::validate_advanced(
            &self.std_tab.adv,
            &self.std_tab.password,
            self.std_tab.keyfile.as_ref(),
        ) {
            Ok(o) => o,
            Err(e) => {
                self.show_error(e);
                return;
            }
        };

        let Some(out_path) = Self::pick_save_vault_path(opts.carrier_path.as_deref()) else {
            return;
        };

        let job = PendingEncryptJob::Standard {
            real_path,
            decoy_path,
            password: self.std_tab.password.clone(),
            real_keyfile: self.std_tab.keyfile.clone(),
            opts,
        };

        if fs::symlink_metadata(&out_path).is_ok() {
            self.modal = Some(ActiveModal::ConfirmEncryptOverwrite {
                target: out_path,
                on_confirm: job,
            });
        } else {
            self.spawn_encrypt_worker(ctx, out_path, job);
        }
    }

    fn start_multi_encrypt(&mut self, ctx: &egui::Context) {
        let Some(real_path) = self.multi_tab.real_path.clone() else {
            self.show_error("Please select a real file or folder.");
            return;
        };
        if self.multi_tab.password.is_empty() {
            self.show_error("Real password cannot be empty.");
            return;
        }
        if self.multi_tab.password != self.multi_tab.confirm {
            self.show_error("Real passwords do not match.");
            return;
        }

        let mut specs = vec![PayloadSpec {
            input: PayloadInput::Path(real_path.clone()),
            password: self.multi_tab.password.clone(),
            keyfile_path: self.multi_tab.keyfile.clone(),
            keyfile_bytes: None,
        }];
        let mut source_files = vec![real_path];

        let mut decoy_idx = 0usize;
        for d in &self.multi_tab.decoys {
            if let Some(p) = &d.path {
                decoy_idx += 1;
                if d.password.is_empty() {
                    self.show_error("Every selected decoy vault must have a password.");
                    return;
                }
                if self.multi_tab.keyfile.is_some() && d.keyfile.is_none() {
                    self.show_error(format!(
                        "Real Keyfile (2FA) is enabled, so Decoy Vault #{decoy_idx} must also use a 2FA keyfile (otherwise unlocking the decoy without 2FA reveals it). Select a keyfile or click 'Use Real 2FA'."
                    ));
                    return;
                }
                specs.push(PayloadSpec {
                    input: PayloadInput::Path(p.clone()),
                    password: d.password.clone(),
                    keyfile_path: d.keyfile.clone(),
                    keyfile_bytes: None,
                });
                source_files.push(p.clone());
            }
        }
        if specs.len() < 2 {
            self.show_error("Please add at least one decoy vault with file/folder and password.");
            return;
        }

        let opts = match Self::validate_advanced(
            &self.multi_tab.adv,
            &self.multi_tab.password,
            self.multi_tab.keyfile.as_ref(),
        ) {
            Ok(o) => o,
            Err(e) => {
                self.show_error(e);
                return;
            }
        };

        let total_slots = specs.len() + usize::from(opts.selfdestruct_password.is_some());
        if total_slots > V4_MAX_SLOTS {
            self.show_error(format!(
                "Total slots cannot exceed {V4_MAX_SLOTS} (1 real + decoys + self-destruct)."
            ));
            return;
        }

        let Some(out_path) = Self::pick_save_vault_path(opts.carrier_path.as_deref()) else {
            return;
        };

        let job = PendingEncryptJob::Multi {
            specs,
            source_files,
            opts,
        };

        if fs::symlink_metadata(&out_path).is_ok() {
            self.modal = Some(ActiveModal::ConfirmEncryptOverwrite {
                target: out_path,
                on_confirm: job,
            });
        } else {
            self.spawn_encrypt_worker(ctx, out_path, job);
        }
    }

    fn start_decrypt(&mut self, ctx: &egui::Context) {
        let Some(vault_path) = self.dec_tab.vault_path.clone() else {
            self.show_error("Please select an encrypted vault or carrier file.");
            return;
        };
        if self.dec_tab.password.is_empty() {
            self.show_error("Please enter a password.");
            return;
        }

        self.busy = true;
        self.status_is_error = false;
        self.progress = 0.25;
        self.status_text =
            "Probing encrypted vault (Argon2id + 8 constant-count slots)...".to_string();

        let pw = self.dec_tab.password.clone();
        let kf = self.dec_tab.keyfile.clone();
        let (tx, rx) = mpsc::channel();
        self.worker_rx = Some(rx);
        let ctx_clone = ctx.clone();

        thread::spawn(move || {
            let opts = DecryptOptions {
                keyfile_path: kf,
                ..Default::default()
            };
            let tx_resolve = tx.clone();
            let ctx_resolve = ctx_clone.clone();

            let res = decrypt_v4_file(
                &vault_path,
                &pw,
                Some(move |meta: &SlotMetadata| {
                    let (reply_tx, reply_rx) = mpsc::channel();
                    let _ = tx_resolve.send(WorkerMsg::ResolveDecryptOutput {
                        meta: meta.clone(),
                        reply: reply_tx,
                    });
                    ctx_resolve.request_repaint();
                    reply_rx.recv().ok().flatten()
                }),
                &opts,
            );

            let _ = tx.send(WorkerMsg::DecryptDone(res));
            ctx_clone.request_repaint();
        });
    }

    fn poll_worker(&mut self, ctx: &egui::Context) {
        let mut clear_rx = false;
        let mut queued_msgs = Vec::new();
        if let Some(rx) = &self.worker_rx {
            while let Ok(msg) = rx.try_recv() {
                queued_msgs.push(msg);
            }
        }

        for msg in queued_msgs {
            match msg {
                WorkerMsg::EncryptDone {
                    result,
                    output_path,
                    source_files,
                    is_standard,
                    used_keyfile,
                } => {
                    self.busy = false;
                    clear_rx = true;
                    match result {
                        Ok(res) => {
                            self.progress = 1.0;
                            self.status_is_error = false;
                            self.status_text = "Vault encrypted successfully".to_string();
                            self.push_toast(ctx, "Vault saved");
                            let mb = (res.final_size as f64) / (1024.0 * 1024.0);
                            let carrier_note = if res.carrier_used {
                                " (appended to carrier)"
                            } else {
                                ""
                            };
                            let kf_note = if is_standard && used_keyfile {
                                "\nNote: Both decoy passwords also require the same 2FA keyfile (plausible deniability)."
                            } else {
                                ""
                            };
                            let summary = if is_standard {
                                format!(
                                    "v0x04 Zero-Leak Vault created!\nSaved to: {}\nFinal size: {mb:.2} MB{carrier_note}{kf_note}",
                                    output_path.display()
                                )
                            } else {
                                format!(
                                    "v0x04 Multi-Vault created ({} active slots, 8 indistinguishable slots total)!\nSaved to: {}\nFinal size: {mb:.2} MB{carrier_note}",
                                    res.slots_stats.len(),
                                    output_path.display()
                                )
                            };
                            let fake_passwords = match (res.fake_password_1, res.fake_password_2) {
                                (Some(f1), Some(f2)) => Some((f1, f2)),
                                _ => None,
                            };
                            self.copied_hint = None;
                            self.modal = Some(ActiveModal::EncryptComplete {
                                summary,
                                fake_passwords,
                                output_path,
                                source_files,
                            });
                        }
                        Err(e) => {
                            self.progress = 0.0;
                            self.show_error(format!("Encryption failed: {e}"));
                        }
                    }
                }
                WorkerMsg::ResolveDecryptOutput { meta, reply } => {
                    if meta.is_archive {
                        let picked = rfd::FileDialog::new()
                            .set_title("Select Parent Folder for Extracted Vault")
                            .pick_folder();
                        let resolved = picked.map(|dir| {
                            let target = unique_nonexistent_path(&dir, &meta.filename, true);
                            (target, false)
                        });
                        let _ = reply.send(resolved);
                    } else {
                        let mut dlg = rfd::FileDialog::new()
                            .set_title("Save Decrypted File")
                            .set_file_name(&meta.filename);
                        if let Some(ext) =
                            Path::new(&meta.filename).extension().and_then(|s| s.to_str())
                        {
                            dlg = dlg.add_filter(ext, &[ext]).add_filter("All Files", &["*"]);
                        }
                        if let Some(chosen) = dlg.save_file() {
                            if fs::symlink_metadata(&chosen).is_ok() {
                                self.modal = Some(ActiveModal::ConfirmDecryptOverwrite {
                                    target: chosen,
                                    reply: Some(reply),
                                });
                            } else {
                                let _ = reply.send(Some((chosen, false)));
                            }
                        } else {
                            let _ = reply.send(None);
                        }
                    }
                    ctx.request_repaint();
                }
                WorkerMsg::DecryptDone(res) => {
                    self.busy = false;
                    clear_rx = true;
                    match res {
                        Ok(DecryptOutcome::OkFile {
                            format_version,
                            is_archive,
                            output_path,
                            carrier_detected,
                            ..
                        }) => {
                            self.progress = 1.0;
                            self.status_is_error = false;
                            self.status_text = "Decryption complete".to_string();
                            self.push_toast(ctx, "Recovered cleanly");
                            let kind = if is_archive {
                                "Folder vault extracted"
                            } else {
                                "File decrypted"
                            };
                            let carrier_note = if carrier_detected {
                                " (from carrier container)"
                            } else {
                                ""
                            };
                            self.show_success(format!(
                                "{kind} successfully!\nFormat: v{format_version}{carrier_note}\nSaved to: {}",
                                output_path.display()
                            ));
                        }
                        Ok(DecryptOutcome::NotMatched) => {
                            self.progress = 0.0;
                            self.show_error("Invalid password, wrong keyfile, or corrupted file.");
                        }
                        Ok(DecryptOutcome::Wiped) => {
                            self.progress = 0.0;
                            self.status_is_error = false;
                            self.status_text = "Self-destruct completed (best-effort)".to_string();
                            self.show_success(
                                "Self-destruct completed (best-effort; SSD wear-leveling, journals, snapshots, or backups may retain data).",
                            );
                        }
                        Ok(DecryptOutcome::WipeFailed) => {
                            self.progress = 0.0;
                            self.show_error(
                                "Decryption denied: file could not be removed from disk.",
                            );
                        }
                        Ok(DecryptOutcome::Cancelled) => {
                            self.progress = 0.0;
                            self.status_is_error = false;
                            self.status_text = "Cancelled".to_string();
                        }
                        Ok(DecryptOutcome::OkBytes { .. }) => {}
                        Err(e) => {
                            self.progress = 0.0;
                            self.show_error(format!("Decryption failed: {e}"));
                        }
                    }
                }
            }
        }

        if clear_rx {
            self.worker_rx = None;
        }
    }

    fn render_advanced_cards(
        ui: &mut egui::Ui,
        id_prefix: &str,
        adv: &mut AdvancedOptionsState,
        pending_toast: &mut Option<String>,
    ) {
        glass_card(ui, Some("Self-Destruct (Optional)"), |ui| {
            ui.label(
                egui::RichText::new(
                    "Entering this password runs a best-effort overwrite-and-unlink on the vault (1 random pass + 1 zero pass). SSD wear-leveling, journals, VSS snapshots, and backups cannot be erased by software.",
                )
                .size(FONT_SIZE_HINT)
                .color(SEMANTIC_DANGER_SOFT),
            );
            ui.add_space(SPACE_1);
            glass_toggle(
                ui,
                &format!("{id_prefix}_sd_tog"),
                &mut adv.sd_enabled,
                "Enable hidden self-destruct slot",
            );
            if adv.sd_enabled {
                ui.add_space(SPACE_1);
                password_input_with_strength(
                    ui,
                    &format!("{id_prefix}_sd_pw"),
                    "Self-destruct password",
                    &mut adv.sd_password,
                    &mut adv.sd_pw_visible,
                    true,
                );
                ui.add_space(SPACE_1);
                password_input_with_strength(
                    ui,
                    &format!("{id_prefix}_sd_cf"),
                    "Confirm self-destruct password",
                    &mut adv.sd_confirm,
                    &mut adv.sd_confirm_visible,
                    false,
                );
                ui.add_space(SPACE_1);
                if let Some(msg) = path_drop_zone(
                    ui,
                    &format!("{id_prefix}_sd_kf"),
                    "Self-destruct Keyfile (Optional)",
                    &mut adv.sd_keyfile,
                    false,
                    true,
                    "Select Self-Destruct Keyfile",
                ) {
                    *pending_toast = Some(msg);
                }
            }
        });

        ui.add_space(SPACE_2);
        glass_card(ui, Some("Padding & Size Obfuscation (Optional)"), |ui| {
            glass_toggle(
                ui,
                &format!("{id_prefix}_pad_tog"),
                &mut adv.padding_enabled,
                "Pad container to target size (MB)",
            );
            if adv.padding_enabled {
                ui.add_space(SPACE_1);
                ui.horizontal(|ui| {
                    ui.label(
                        egui::RichText::new("Target final size:")
                            .size(FONT_SIZE_BODY)
                            .color(TEXT_SECONDARY),
                    );
                    themed_text_input(
                        ui,
                        &format!("{id_prefix}_pad_mb"),
                        &mut adv.padding_mb_text,
                        "0",
                        false,
                        112.0,
                    );
                    ui.label(
                        egui::RichText::new("MB")
                            .size(FONT_SIZE_BODY)
                            .color(TEXT_SECONDARY),
                    );
                });
            }
        });

        ui.add_space(SPACE_2);
        glass_card(ui, Some("Carrier File Container (Optional Appended Mode)"), |ui| {
            ui.label(
                egui::RichText::new(
                    "Appends the encrypted vault after a benign file (e.g. .png, .jpg, .mp4, .pdf) with zero plaintext markers. Not format-aware steganography: anyone holding the original carrier can detect appended bytes by comparing size or hashes.",
                )
                .size(FONT_SIZE_HINT)
                .color(TEXT_SECONDARY),
            );
            ui.add_space(SPACE_1);
            if let Some(msg) = path_drop_zone(
                ui,
                &format!("{id_prefix}_carrier"),
                "Select Carrier File (Optional)",
                &mut adv.carrier_path,
                false,
                true,
                "Select Carrier File",
            ) {
                *pending_toast = Some(msg);
            }
        });
    }

    fn render_standard_tab(
        &mut self,
        ui: &mut egui::Ui,
        ctx: &egui::Context,
        pending_toast: &mut Option<String>,
    ) {
        glass_card(ui, Some("Real File or Folder"), |ui| {
            if let Some(msg) = path_drop_zone(
                ui,
                "std_real_path",
                "Select or drop file/folder to protect",
                &mut self.std_tab.real_path,
                true,
                false,
                "Select Real File",
            ) {
                *pending_toast = Some(msg);
            }
        });

        ui.add_space(SPACE_2);
        glass_card(ui, Some("Decoy File or Folder"), |ui| {
            if let Some(msg) = path_drop_zone(
                ui,
                "std_decoy_path",
                "Select or drop decoy file/folder",
                &mut self.std_tab.decoy_path,
                true,
                false,
                "Select Decoy File",
            ) {
                *pending_toast = Some(msg);
            }
        });

        ui.add_space(SPACE_2);
        glass_card(ui, Some("Real Password & Keyfile"), |ui| {
            password_input_with_strength(
                ui,
                "std_pw",
                "Password",
                &mut self.std_tab.password,
                &mut self.std_tab.pw_visible,
                true,
            );
            ui.add_space(SPACE_1);
            password_input_with_strength(
                ui,
                "std_cf",
                "Confirm Password",
                &mut self.std_tab.confirm,
                &mut self.std_tab.confirm_visible,
                false,
            );
            ui.add_space(SPACE_1);
            if let Some(msg) = path_drop_zone(
                ui,
                "std_kf",
                "Real Keyfile (Optional 2FA file — also binds to decoys)",
                &mut self.std_tab.keyfile,
                false,
                true,
                "Select Real Keyfile",
            ) {
                *pending_toast = Some(msg);
            }
        });

        ui.add_space(SPACE_2);
        Self::render_advanced_cards(ui, "std", &mut self.std_tab.adv, pending_toast);

        ui.add_space(SPACE_3);
        ui.vertical_centered(|ui| {
            if themed_button(
                ui,
                "Encrypt Vault (v0x04)",
                ButtonVariant::Primary,
                Vec2::new(232.0, CONTROL_HEIGHT),
            )
            .clicked()
            {
                self.start_standard_encrypt(ctx);
            }
        });
    }

    fn render_multi_tab(
        &mut self,
        ui: &mut egui::Ui,
        ctx: &egui::Context,
        pending_toast: &mut Option<String>,
    ) {
        glass_card(ui, Some("Real File or Folder"), |ui| {
            if let Some(msg) = path_drop_zone(
                ui,
                "multi_real_path",
                "Select or drop file/folder to protect",
                &mut self.multi_tab.real_path,
                true,
                false,
                "Select Real File",
            ) {
                *pending_toast = Some(msg);
            }
        });

        ui.add_space(SPACE_2);
        glass_card(ui, Some("Real Password & Keyfile"), |ui| {
            password_input_with_strength(
                ui,
                "multi_pw",
                "Real Password",
                &mut self.multi_tab.password,
                &mut self.multi_tab.pw_visible,
                true,
            );
            ui.add_space(SPACE_1);
            password_input_with_strength(
                ui,
                "multi_cf",
                "Confirm Real Password",
                &mut self.multi_tab.confirm,
                &mut self.multi_tab.confirm_visible,
                false,
            );
            ui.add_space(SPACE_1);
            if let Some(msg) = path_drop_zone(
                ui,
                "multi_kf",
                "Real Keyfile (Optional 2FA file)",
                &mut self.multi_tab.keyfile,
                false,
                true,
                "Select Real Keyfile",
            ) {
                *pending_toast = Some(msg);
            }
        });

        ui.add_space(SPACE_2);
        let mut remove_idx = None;
        let decoy_count = self.multi_tab.decoys.len();
        let real_keyfile_clone = self.multi_tab.keyfile.clone();
        let next_id = &mut self.multi_tab.next_decoy_id;
        let decoys = &mut self.multi_tab.decoys;

        glass_card(
            ui,
            Some("Decoy Files / Folders (Up to 6 with Self-Destruct, 7 without)"),
            |ui| {
                for (idx, d) in decoys.iter_mut().enumerate() {
                    glass_subcard(ui, |ui| {
                        ui.horizontal(|ui| {
                            ui.label(
                                egui::RichText::new(format!("Decoy Vault #{}", idx + 1))
                                    .size(FONT_SIZE_SECTION)
                                    .strong()
                                    .color(TEXT_PRIMARY),
                            );
                            ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
                                if themed_button(
                                    ui,
                                    "Remove",
                                    ButtonVariant::Ghost,
                                    Vec2::new(72.0, 28.0),
                                )
                                .clicked()
                                {
                                    remove_idx = Some(idx);
                                }
                                if let Some(ref rkf) = real_keyfile_clone {
                                    if d.keyfile.as_ref() != Some(rkf)
                                        && themed_button(
                                            ui,
                                            "Use Real 2FA",
                                            ButtonVariant::Secondary,
                                            Vec2::new(108.0, 28.0),
                                        )
                                        .clicked()
                                    {
                                        d.keyfile = Some(rkf.clone());
                                    }
                                }
                            });
                        });
                        ui.add_space(SPACE_1);
                        if let Some(msg) = path_drop_zone(
                            ui,
                            &format!("decoy_path_{}", d.id),
                            "Decoy File or Folder",
                            &mut d.path,
                            true,
                            false,
                            "Select Decoy File",
                        ) {
                            *pending_toast = Some(msg);
                        }
                        ui.add_space(SPACE_1);
                        if let Some(msg) = path_drop_zone(
                            ui,
                            &format!("decoy_kf_{}", d.id),
                            "Decoy Keyfile (Optional)",
                            &mut d.keyfile,
                            false,
                            true,
                            "Select Decoy Keyfile",
                        ) {
                            *pending_toast = Some(msg);
                        }
                        ui.add_space(SPACE_1);
                        password_input_with_strength(
                            ui,
                            &format!("decoy_pw_{}", d.id),
                            "Decoy Password",
                            &mut d.password,
                            &mut d.pw_visible,
                            true,
                        );
                    });
                    ui.add_space(SPACE_1);
                }

                ui.vertical_centered(|ui| {
                    if decoy_count < V4_MAX_SLOTS - 1
                        && themed_button(
                            ui,
                            "+ Add Decoy Vault",
                            ButtonVariant::Secondary,
                            Vec2::new(192.0, CONTROL_HEIGHT),
                        )
                        .clicked()
                    {
                        decoys.push(DecoyEntryState {
                            id: *next_id,
                            path: None,
                            keyfile: real_keyfile_clone.clone(),
                            password: String::new(),
                            pw_visible: false,
                        });
                        *next_id += 1;
                    }
                });
            },
        );
        if let Some(idx) = remove_idx {
            self.multi_tab.decoys.remove(idx);
        }

        ui.add_space(SPACE_2);
        Self::render_advanced_cards(ui, "multi", &mut self.multi_tab.adv, pending_toast);

        ui.add_space(SPACE_3);
        ui.vertical_centered(|ui| {
            if themed_button(
                ui,
                "Encrypt Multi-Vault (v0x04)",
                ButtonVariant::Primary,
                Vec2::new(240.0, CONTROL_HEIGHT),
            )
            .clicked()
            {
                self.start_multi_encrypt(ctx);
            }
        });
    }

    fn render_decrypt_tab(
        &mut self,
        ui: &mut egui::Ui,
        ctx: &egui::Context,
        pending_toast: &mut Option<String>,
    ) {
        glass_card(ui, Some("Encrypted Vault or Carrier File"), |ui| {
            if let Some(msg) = path_drop_zone(
                ui,
                "dec_vault_path",
                "Select or drop .hcrypt vault or carrier file (.png/.mp4/.pdf/etc.)",
                &mut self.dec_tab.vault_path,
                false,
                false,
                "Select Vault or Carrier File",
            ) {
                *pending_toast = Some(msg);
            }
        });

        ui.add_space(SPACE_2);
        glass_card(ui, Some("Credentials (v0x04 Vault & Carrier Disguise)"), |ui| {
            password_input_with_strength(
                ui,
                "dec_pw",
                "Enter password",
                &mut self.dec_tab.password,
                &mut self.dec_tab.pw_visible,
                false,
            );
            ui.add_space(SPACE_1);
            if let Some(msg) = path_drop_zone(
                ui,
                "dec_kf",
                "Keyfile (Optional — only if slot uses a keyfile)",
                &mut self.dec_tab.keyfile,
                false,
                true,
                "Select Keyfile",
            ) {
                *pending_toast = Some(msg);
            }
        });

        ui.add_space(SPACE_3);
        ui.vertical_centered(|ui| {
            if themed_button(
                ui,
                "Decrypt Vault",
                ButtonVariant::Primary,
                Vec2::new(216.0, CONTROL_HEIGHT),
            )
            .clicked()
            {
                self.start_decrypt(ctx);
            }
        });
    }

    fn render_modal(&mut self, ctx: &egui::Context) {
        let Some(modal) = self.modal.take() else {
            return;
        };

        let screen = ctx.screen_rect();
        egui::Area::new(egui::Id::new("modal_backdrop"))
            .order(egui::Order::Middle)
            .fixed_pos(screen.min)
            .show(ctx, |ui| {
                ui.allocate_exact_size(screen.size(), egui::Sense::click());
                ui.painter()
                    .rect_filled(screen, Rounding::same(RADIUS_MD), SURFACE_MODAL_SCRIM);
            });

        let mut next_modal: Option<ActiveModal> = None;
        let mut launch_encrypt: Option<(PathBuf, PendingEncryptJob)> = None;
        let mut wipe_sources: Option<(PathBuf, Vec<PathBuf>)> = None;

        egui::Window::new("modal_window")
            .title_bar(false)
            .collapsible(false)
            .resizable(false)
            .anchor(Align2::CENTER_CENTER, Vec2::ZERO)
            .fixed_size(Vec2::new(504.0, 0.0))
            .order(egui::Order::Foreground)
            .frame(
                Frame::none()
                    .fill(SURFACE_MODAL)
                    .stroke(Stroke::new(1.0_f32, BORDER_GLASS))
                    .rounding(Rounding::same(RADIUS_LG))
                    .inner_margin(Margin::same(SPACE_3)),
            )
            .show(ctx, |ui| match modal {
                ActiveModal::Message {
                    title,
                    body,
                    is_error,
                } => {
                    let accent = if is_error {
                        SEMANTIC_DANGER
                    } else {
                        SEMANTIC_SUCCESS
                    };
                    ui.label(
                        egui::RichText::new(&title)
                            .font(FontId::proportional(FONT_SIZE_TITLE + 2.0))
                            .strong()
                            .color(accent),
                    );
                    ui.add_space(SPACE_1);
                    ui.label(
                        egui::RichText::new(&body)
                            .size(FONT_SIZE_BODY)
                            .color(TEXT_PRIMARY),
                    );
                    ui.add_space(SPACE_2);
                    let mut close = false;
                    ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
                        if themed_button(
                            ui,
                            "OK",
                            ButtonVariant::Primary,
                            Vec2::new(112.0, CONTROL_HEIGHT),
                        )
                        .clicked()
                        {
                            close = true;
                        }
                    });
                    if !close {
                        next_modal = Some(ActiveModal::Message {
                            title,
                            body,
                            is_error,
                        });
                    }
                }
                ActiveModal::EncryptComplete {
                    summary,
                    fake_passwords,
                    output_path,
                    source_files,
                } => {
                    ui.label(
                        egui::RichText::new("Encryption Complete")
                            .font(FontId::proportional(FONT_SIZE_TITLE + 2.0))
                            .strong()
                            .color(SEMANTIC_SUCCESS),
                    );
                    ui.add_space(SPACE_1);
                    ui.label(
                        egui::RichText::new(&summary)
                            .size(FONT_SIZE_BODY)
                            .color(TEXT_PRIMARY),
                    );

                    if let Some((ref fp1, ref fp2)) = fake_passwords {
                        ui.add_space(SPACE_2);
                        Frame::none()
                            .fill(SURFACE_INPUT)
                            .stroke(Stroke::new(1.0_f32, BORDER_GLASS))
                            .rounding(Rounding::same(RADIUS_MD))
                            .inner_margin(Margin::same(SPACE_2))
                            .show(ui, |ui| {
                                ui.set_width(ui.available_width());
                                ui.label(
                                    egui::RichText::new(
                                        "Generated CSPRNG Decoy Passwords (save for plausible deniability):",
                                    )
                                    .size(FONT_SIZE_HINT)
                                    .color(TEXT_SECONDARY),
                                );
                                ui.add_space(SPACE_1);
                                for (lbl, pw) in [("Decoy 1", fp1), ("Decoy 2", fp2)] {
                                    ui.horizontal(|ui| {
                                        ui.label(
                                            egui::RichText::new(format!("{lbl}: {pw}"))
                                                .monospace()
                                                .size(FONT_SIZE_BODY)
                                                .color(SEMANTIC_WARNING),
                                        );
                                        ui.with_layout(
                                            egui::Layout::right_to_left(Align::Center),
                                            |ui| {
                                                if themed_button(
                                                    ui,
                                                    "Copy",
                                                    ButtonVariant::Secondary,
                                                    Vec2::new(72.0, 32.0),
                                                )
                                                .clicked()
                                                {
                                                    ctx.copy_text(pw.clone());
                                                    self.copied_hint = Some(format!(
                                                        "{lbl} copied to clipboard"
                                                    ));
                                                }
                                            },
                                        );
                                    });
                                }
                                if let Some(hint) = &self.copied_hint {
                                    ui.add_space(4.0);
                                    ui.label(
                                        egui::RichText::new(hint)
                                            .size(FONT_SIZE_HINT)
                                            .color(SEMANTIC_SUCCESS),
                                    );
                                }
                            });
                    }

                    ui.add_space(SPACE_2);
                    ui.label(
                        egui::RichText::new(
                            "Best-effort overwrite and delete original source files? (Folders stay intact; cannot erase SSD flash blocks, journals, VSS snapshots, or backups.)",
                        )
                        .size(FONT_SIZE_BODY)
                        .color(TEXT_PRIMARY),
                    );
                    ui.add_space(SPACE_2);
                    let mut decided = false;
                    ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
                        if themed_button(
                            ui,
                            "Keep Originals",
                            ButtonVariant::Secondary,
                            Vec2::new(136.0, CONTROL_HEIGHT),
                        )
                        .clicked()
                        {
                            decided = true;
                        }
                        if themed_button(
                            ui,
                            "Overwrite & Delete",
                            ButtonVariant::Danger,
                            Vec2::new(160.0, CONTROL_HEIGHT),
                        )
                        .clicked()
                        {
                            decided = true;
                            wipe_sources = Some((output_path.clone(), source_files.clone()));
                        }
                    });
                    if !decided {
                        next_modal = Some(ActiveModal::EncryptComplete {
                            summary,
                            fake_passwords,
                            output_path,
                            source_files,
                        });
                    }
                }
                ActiveModal::ConfirmEncryptOverwrite { target, on_confirm } => {
                    ui.label(
                        egui::RichText::new("Confirm Overwrite")
                            .font(FontId::proportional(FONT_SIZE_TITLE + 2.0))
                            .strong()
                            .color(SEMANTIC_WARNING),
                    );
                    ui.add_space(SPACE_1);
                    ui.label(
                        egui::RichText::new(format!(
                            "Destination already exists:\n{}\n\nOverwrite this file?",
                            target.display()
                        ))
                        .size(FONT_SIZE_BODY)
                        .color(TEXT_PRIMARY),
                    );
                    ui.add_space(SPACE_2);
                    let mut decided = false;
                    ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
                        if themed_button(
                            ui,
                            "Cancel",
                            ButtonVariant::Secondary,
                            Vec2::new(104.0, CONTROL_HEIGHT),
                        )
                        .clicked()
                        {
                            decided = true;
                        }
                        if themed_button(
                            ui,
                            "Overwrite",
                            ButtonVariant::Danger,
                            Vec2::new(120.0, CONTROL_HEIGHT),
                        )
                        .clicked()
                        {
                            decided = true;
                            let mut job = on_confirm.clone();
                            match &mut job {
                                PendingEncryptJob::Standard { opts, .. } => {
                                    opts.allow_overwrite = true
                                }
                                PendingEncryptJob::Multi { opts, .. } => opts.allow_overwrite = true,
                            }
                            launch_encrypt = Some((target.clone(), job));
                        }
                    });
                    if !decided {
                        next_modal = Some(ActiveModal::ConfirmEncryptOverwrite { target, on_confirm });
                    }
                }
                ActiveModal::ConfirmDecryptOverwrite { target, mut reply } => {
                    ui.label(
                        egui::RichText::new("Confirm Overwrite")
                            .font(FontId::proportional(FONT_SIZE_TITLE + 2.0))
                            .strong()
                            .color(SEMANTIC_WARNING),
                    );
                    ui.add_space(SPACE_1);
                    ui.label(
                        egui::RichText::new(format!(
                            "Destination already exists:\n{}\n\nOverwrite this file?",
                            target.display()
                        ))
                        .size(FONT_SIZE_BODY)
                        .color(TEXT_PRIMARY),
                    );
                    ui.add_space(SPACE_2);
                    let mut decided = false;
                    ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
                        if themed_button(
                            ui,
                            "Cancel",
                            ButtonVariant::Secondary,
                            Vec2::new(104.0, CONTROL_HEIGHT),
                        )
                        .clicked()
                        {
                            decided = true;
                            if let Some(tx) = reply.take() {
                                let _ = tx.send(None);
                            }
                        }
                        if themed_button(
                            ui,
                            "Overwrite",
                            ButtonVariant::Danger,
                            Vec2::new(120.0, CONTROL_HEIGHT),
                        )
                        .clicked()
                        {
                            decided = true;
                            if let Some(tx) = reply.take() {
                                let _ = tx.send(Some((target.clone(), true)));
                            }
                        }
                    });
                    if !decided {
                        next_modal = Some(ActiveModal::ConfirmDecryptOverwrite { target, reply });
                    }
                }
            });

        self.modal = next_modal;

        if let Some((out_path, job)) = launch_encrypt {
            self.spawn_encrypt_worker(ctx, out_path, job);
        }
        if let Some((out_path, srcs)) = wipe_sources {
            let wipe = wipe_source_files_checked(&srcs, &out_path);
            if !wipe.failed.is_empty() {
                let failed_list = wipe
                    .failed
                    .iter()
                    .map(|p| p.display().to_string())
                    .collect::<Vec<_>>()
                    .join("\n  - ");
                self.show_error(format!(
                    "Vault created, but best-effort source deletion failed for {} file(s) ({} succeeded):\n  - {}\n\nFailed files may still remain on disk.",
                    wipe.failed.len(),
                    wipe.succeeded.len(),
                    failed_list
                ));
            } else if wipe.succeeded.is_empty() {
                self.show_success(
                    "Vault created. No source files were removed (folders are left intact).",
                );
            } else {
                self.show_success(format!(
                    "Vault created and {} source file(s) overwritten and unlinked (best-effort; SSD wear-leveling, journals, snapshots, and backups may retain prior copies).",
                    wipe.succeeded.len()
                ));
            }
        }
    }
}

impl HoneyCryptGuiApp {
    fn draw_app_ui(&mut self, ctx: &egui::Context) {
        self.poll_worker(ctx);
        let time_sec = ctx.input(|i| i.time);
        if self.busy {
            ctx.request_repaint();
        }
        if let Some((_, expires)) = &self.toast {
            if time_sec >= *expires {
                self.toast = None;
            }
        }

        let screen_rect = ctx.screen_rect();
        paint_window_shell(
            &ctx.layer_painter(egui::LayerId::background()),
            screen_rect,
            self.backdrop,
        );
        handle_window_resize_edges(ctx);

        let mut pending_toast: Option<String> = None;

        egui::CentralPanel::default()
            .frame(Frame::none().inner_margin(Margin::symmetric(SPACE_3, SPACE_2)))
            .show(ctx, |ui| {
                // Integrated custom borderless title bar stays interactive
                render_custom_title_bar(ui, ctx, self.backdrop);
                ui.add_space(SPACE_2);

                if self.busy || self.modal.is_some() {
                    ui.disable();
                }

                // Segmented Pill Tab Bar
                let tab_items = [
                    (ActiveTab::Standard, "Standard"),
                    (ActiveTab::MultiDecoy, "Multi-Decoy"),
                    (ActiveTab::Decrypt, "Decrypt"),
                ];
                segmented_tabs(ui, "main_tabs", &tab_items, &mut self.tab);

                ui.add_space(SPACE_2);

                // Scrollable Main Body + Status Footer
                let footer_h = 44.0 + SPACE_2;
                let body_h = (ui.available_height() - footer_h).max(220.0);

                ui.allocate_ui_with_layout(
                    Vec2::new(ui.available_width(), body_h),
                    egui::Layout::top_down(Align::LEFT),
                    |ui| {
                        ScrollArea::vertical()
                            .auto_shrink([false, false])
                            .show(ui, |ui| {
                                let scroll_w = (ui.available_width() - RADIUS_SM).max(220.0);
                                ui.allocate_ui_with_layout(
                                    Vec2::new(scroll_w, 0.0),
                                    egui::Layout::top_down(Align::LEFT),
                                    |ui| {
                                        ui.set_width(scroll_w);
                                        ui.set_max_width(scroll_w);
                                        match self.tab {
                                            ActiveTab::Standard => {
                                                self.render_standard_tab(ui, ctx, &mut pending_toast)
                                            }
                                            ActiveTab::MultiDecoy => {
                                                self.render_multi_tab(ui, ctx, &mut pending_toast)
                                            }
                                            ActiveTab::Decrypt => {
                                                self.render_decrypt_tab(ui, ctx, &mut pending_toast)
                                            }
                                        }
                                        ui.add_space(SPACE_2);
                                    },
                                );
                            });
                    },
                );

                ui.add_space(SPACE_2);
                let active_toast = self.toast.as_ref().map(|(s, _)| s.as_str());
                status_progress_area(
                    ui,
                    self.progress,
                    &self.status_text,
                    self.status_is_error,
                    self.busy,
                    time_sec,
                    active_toast,
                );
            });

        if let Some(msg) = pending_toast {
            self.push_toast(ctx, msg);
        }

        self.render_modal(ctx);
    }
}

impl eframe::App for HoneyCryptGuiApp {
    fn clear_color(&self, _visuals: &egui::Visuals) -> [f32; 4] {
        [0.0, 0.0, 0.0, 0.0]
    }

    fn update(&mut self, ctx: &egui::Context, frame: &mut eframe::Frame) {
        ensure_no_native_caption(frame);
        self.draw_app_ui(ctx);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_all_tabs_and_controls_render_cleanly_within_viewport() {
        let ctx = egui::Context::default();
        apply_design_system(&ctx);

        let mut app = HoneyCryptGuiApp::default();
        app.std_tab.password = "Thunder!492Nebul@".into();
        app.std_tab.adv.sd_enabled = true;
        app.std_tab.adv.padding_enabled = true;
        app.multi_tab.decoys.push(DecoyEntryState {
            id: 1,
            path: None,
            keyfile: None,
            password: "DecoyPass!99".into(),
            pw_visible: false,
        });

        let raw_input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::Pos2::ZERO,
                egui::vec2(960.0, 780.0),
            )),
            ..Default::default()
        };

        for tab in [ActiveTab::Standard, ActiveTab::MultiDecoy, ActiveTab::Decrypt] {
            app.tab = tab;
            let output = ctx.run(raw_input.clone(), |ctx| {
                app.draw_app_ui(ctx);
            });
            assert!(!output.shapes.is_empty(), "expected rendered UI shapes");
        }
    }
}

fn main() -> eframe::Result<()> {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([960.0, 780.0])
            .with_min_inner_size([840.0, 640.0])
            .with_decorations(false)
            .with_transparent(true)
            .with_title("HoneyCrypt v1.2 (Zero-Leak Vault)"),
        ..Default::default()
    };

    eframe::run_native(
        "HoneyCrypt",
        options,
        Box::new(|cc| {
            apply_design_system(&cc.egui_ctx);
            let backdrop = apply_window_backdrop(cc);
            Ok(Box::new(HoneyCryptGuiApp {
                backdrop,
                ..Default::default()
            }))
        }),
    )
}
