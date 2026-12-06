#![forbid(unsafe_code)]

use std::{
    fmt::Write as _,
    path::{Path, PathBuf},
    sync::mpsc::{self, Receiver, TryRecvError},
    thread::{self, JoinHandle},
};

use aegis_arc::{
    error::AegisError,
    format::{
        Header, HEADER_SIZE, MAGIC, MAX_CHUNK_SIZE, MAX_M_COST_KIB, MAX_P_COST, MAX_T_COST,
        MIN_CHUNK_SIZE, MIN_M_COST_KIB, MIN_P_COST, MIN_T_COST,
    },
    stream::{decrypt_file, encrypt_file, inspect_file, verify_file, EncryptOptions},
};
use eframe::egui::{self, Color32, RichText};
use rfd::FileDialog;
use zeroize::{Zeroize, Zeroizing};

const KILO: u32 = 1024;
const ARCHIVE_EXTENSION: &str = "aarc";
const ACCENT: Color32 = Color32::from_rgb(125, 202, 219);
const SUCCESS: Color32 = Color32::from_rgb(136, 222, 167);
const ERROR: Color32 = Color32::from_rgb(255, 147, 139);

fn main() -> eframe::Result {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default().with_inner_size([560.0, 520.0]),
        ..Default::default()
    };
    eframe::run_native(
        "Aegis Arc",
        options,
        Box::new(|cc| {
            cc.egui_ctx.set_visuals(egui::Visuals::dark());
            Ok(Box::new(ArchiveApp::default()))
        }),
    )
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum Tab {
    #[default]
    Encrypt,
    Decrypt,
    Verify,
    Inspect,
}

impl Tab {
    fn action_label(self) -> &'static str {
        match self {
            Self::Encrypt => "Encrypt File",
            Self::Decrypt => "Decrypt File",
            Self::Verify => "Verify Integrity (No Disk Output)",
            Self::Inspect => unreachable!("Inspect runs when a file is selected"),
        }
    }
}

fn suggested_output(tab: Tab, input: &Path) -> Option<PathBuf> {
    let suffix = match tab {
        Tab::Encrypt => ".aarc",
        Tab::Decrypt => {
            let archive = input
                .extension()
                .is_some_and(|extension| extension.eq_ignore_ascii_case(ARCHIVE_EXTENSION));
            if archive && !matches!(input.file_stem(), Some(stem) if stem == "." || stem == "..") {
                return Some(input.with_extension(""));
            }
            ".decrypted"
        }
        Tab::Verify | Tab::Inspect => return None,
    };
    let mut output = input.as_os_str().to_os_string();
    output.push(suffix);
    Some(output.into())
}

fn hex(bytes: &[u8]) -> String {
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        write!(output, "{byte:02x}").expect("writing to a String is infallible");
    }
    output
}

struct SecurityParameters {
    memory_mib: u32,
    iterations: u32,
    parallelism: u32,
    chunk_kib: u32,
}

impl Default for SecurityParameters {
    fn default() -> Self {
        let defaults = EncryptOptions::default();
        Self {
            memory_mib: defaults.m_cost_kib / KILO,
            iterations: defaults.t_cost,
            parallelism: defaults.p_cost,
            chunk_kib: defaults.chunk_size / KILO,
        }
    }
}

impl SecurityParameters {
    fn options(&self) -> EncryptOptions {
        EncryptOptions {
            m_cost_kib: self.memory_mib * KILO,
            t_cost: self.iterations,
            p_cost: self.parallelism,
            chunk_size: self.chunk_kib * KILO,
        }
    }

    fn show(&mut self, ui: &mut egui::Ui) {
        egui::CollapsingHeader::new("Advanced Security Parameters").show(ui, |ui| {
            ui.add(
                egui::Slider::new(
                    &mut self.memory_mib,
                    MIN_M_COST_KIB / KILO..=MAX_M_COST_KIB / KILO,
                )
                .text("Argon2id memory (MiB)"),
            );
            ui.add(
                egui::Slider::new(&mut self.iterations, MIN_T_COST..=MAX_T_COST).text("Iterations"),
            );
            ui.add(
                egui::Slider::new(&mut self.parallelism, MIN_P_COST..=MAX_P_COST)
                    .text("Parallelism"),
            );
            ui.add(
                egui::Slider::new(
                    &mut self.chunk_kib,
                    MIN_CHUNK_SIZE / KILO..=MAX_CHUNK_SIZE / KILO,
                )
                .text("Chunk size (KiB)"),
            );
            if ui.button("Reset Defaults").clicked() {
                *self = Self::default();
            }
        });
    }
}

#[derive(Default)]
struct Passphrases {
    value: String,
    confirmation: String,
    show: bool,
}

impl Passphrases {
    fn clear(&mut self) {
        self.value.zeroize();
        self.confirmation.zeroize();
        self.show = false;
    }

    fn take(&mut self, confirm: bool) -> Result<Zeroizing<Vec<u8>>, &'static str> {
        let result = if confirm && self.value.is_empty() {
            Err("Enter a passphrase.")
        } else if confirm && self.confirmation.is_empty() {
            Err("Confirm the passphrase.")
        } else if confirm && self.value != self.confirmation {
            Err("Passphrases do not match.")
        } else {
            Ok(Zeroizing::new(self.value.as_bytes().to_vec()))
        };
        self.clear();
        result
    }

    fn show(&mut self, ui: &mut egui::Ui, confirm: bool) {
        ui.horizontal(|ui| {
            ui.strong("Passphrase");
            if ui.button(if self.show { "Hide" } else { "Show" }).clicked() {
                self.show = !self.show;
            }
            if ui.button("Clear").clicked() {
                self.clear();
            }
        });
        passphrase_field(ui, &mut self.value, self.show, "Passphrase");
        if confirm {
            passphrase_field(ui, &mut self.confirmation, self.show, "Confirm passphrase");
        }
    }
}

fn passphrase_field(ui: &mut egui::Ui, text: &mut String, show_passphrase: bool, label: &str) {
    ui.push_id(label, |ui| {
        let mut output = egui::TextEdit::singleline(text)
            .password(!show_passphrase)
            .hint_text(label)
            .desired_width(f32::INFINITY)
            .show(ui);
        // egui's undo history also records password inputs. Discard it after every edit frame.
        output.state.clear_undoer();
        output.state.store(ui.ctx(), output.response.id);
    });
}

#[derive(Default)]
struct Files {
    input: Option<PathBuf>,
    output: Option<PathBuf>,
    overwrite: bool,
    header: Option<Result<Header, AegisError>>,
}

impl Files {
    fn set_input(&mut self, tab: Tab, path: PathBuf) {
        self.output = suggested_output(tab, &path);
        self.header = matches!(tab, Tab::Decrypt | Tab::Inspect).then(|| inspect_file(&path));
        self.input = Some(path);
    }
}

enum Operation {
    Encrypt(PathBuf, bool, EncryptOptions),
    Decrypt(PathBuf, bool),
    Verify,
}

impl Operation {
    fn run(self, input: &Path, passphrase: &[u8]) -> Result<Option<PathBuf>, AegisError> {
        match self {
            Self::Encrypt(output, overwrite, options) => {
                encrypt_file(input, &output, passphrase, &options, overwrite)?;
                Ok(Some(output))
            }
            Self::Decrypt(output, overwrite) => {
                decrypt_file(input, &output, passphrase, overwrite)?;
                Ok(Some(output))
            }
            Self::Verify => {
                verify_file(input, passphrase)?;
                Ok(None)
            }
        }
    }
}

struct Worker {
    result: Receiver<Result<Option<PathBuf>, AegisError>>,
    thread: JoinHandle<()>,
}

enum Status {
    Complete(Option<PathBuf>),
    ArchiveError(AegisError),
    InputError(&'static str),
}

#[derive(Default)]
struct ArchiveApp {
    tab: Tab,
    files: [Files; 4],
    params: SecurityParameters,
    passphrases: Passphrases,
    worker: Option<Worker>,
    status: Option<Status>,
}

impl Drop for ArchiveApp {
    fn drop(&mut self) {
        self.passphrases.clear();
        // Let the library finish its atomic write and clean up temporary files on exit.
        if let Some(worker) = self.worker.take() {
            let _ = worker.thread.join();
        }
    }
}

impl ArchiveApp {
    fn set_input(&mut self, path: PathBuf) {
        self.files[self.tab as usize].set_input(self.tab, path);
        self.status = None;
    }

    fn start(&mut self, ctx: &egui::Context) {
        let files = &self.files[self.tab as usize];
        let Some(input) = files.input.clone() else {
            self.passphrases.clear();
            self.status = Some(Status::InputError("Choose an input file."));
            return;
        };
        let operation = match (self.tab, files.output.clone()) {
            (Tab::Encrypt, Some(output)) => {
                Operation::Encrypt(output, files.overwrite, self.params.options())
            }
            (Tab::Decrypt, Some(output)) => Operation::Decrypt(output, files.overwrite),
            (Tab::Verify, _) => Operation::Verify,
            _ => {
                self.passphrases.clear();
                self.status = Some(Status::InputError("Choose an output file."));
                return;
            }
        };
        let passphrase = match self.passphrases.take(self.tab == Tab::Encrypt) {
            Ok(passphrase) => passphrase,
            Err(message) => {
                self.status = Some(Status::InputError(message));
                return;
            }
        };
        let (sender, result) = mpsc::channel();
        ctx.request_repaint();
        let ctx = ctx.clone();
        let thread = thread::spawn(move || {
            let result = operation.run(&input, &passphrase);
            drop(passphrase);
            let _ = sender.send(result);
            ctx.request_repaint();
        });
        self.worker = Some(Worker { result, thread });
        self.status = None;
    }

    fn poll_worker(&mut self) {
        let Some(worker) = &self.worker else { return };
        let status = match worker.result.try_recv() {
            Ok(Ok(output)) => Status::Complete(output),
            Ok(Err(error)) => Status::ArchiveError(error),
            Err(TryRecvError::Empty) => return,
            Err(TryRecvError::Disconnected) => {
                Status::InputError("The operation stopped unexpectedly.")
            }
        };
        self.passphrases.clear();
        self.worker = None;
        self.status = Some(status);
    }

    fn form(&mut self, ui: &mut egui::Ui, hovering: bool) {
        let files = &mut self.files[self.tab as usize];
        let outline = if hovering {
            ACCENT
        } else {
            ui.visuals().widgets.noninteractive.bg_stroke.color
        };
        egui::Frame::none()
            .fill(if hovering {
                ACCENT.gamma_multiply(0.14)
            } else {
                ui.visuals().faint_bg_color
            })
            .stroke(egui::Stroke::new(1.0_f32, outline))
            .rounding(6.0)
            .inner_margin(10.0)
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                let picked = ui
                    .horizontal(|ui| {
                        let label = match (hovering, self.tab) {
                            (true, _) => "Release to select this file",
                            (false, Tab::Encrypt) => "Input file",
                            (false, _) => "Archive file",
                        };
                        ui.strong(label);
                        if ui.button("Browse…").clicked() {
                            let mut dialog = FileDialog::new();
                            if self.tab != Tab::Encrypt {
                                dialog =
                                    dialog.add_filter("Aegis Arc archive", &[ARCHIVE_EXTENSION]);
                            }
                            return dialog.pick_file();
                        }
                        None
                    })
                    .inner;
                if let Some(path) = picked {
                    files.set_input(self.tab, path);
                    self.status = None;
                }
                if let Some(path) = &files.input {
                    ui.monospace(path.display().to_string());
                } else {
                    ui.weak("Drop a file here");
                }
            });

        if matches!(self.tab, Tab::Encrypt | Tab::Decrypt) {
            ui.add_space(8.0);
            let output = &mut files.output;
            ui.horizontal(|ui| {
                ui.strong("Output file");
                if ui.button("Save as…").clicked() {
                    let mut dialog = FileDialog::new();
                    if let Some(path) = output.as_ref() {
                        if let Some(name) = path.file_name() {
                            dialog = dialog.set_file_name(name.to_string_lossy());
                        }
                        if let Some(parent) = path.parent() {
                            dialog = dialog.set_directory(parent);
                        }
                    }
                    if let Some(path) = dialog.save_file() {
                        *output = Some(path);
                        self.status = None;
                    }
                }
            });
            if let Some(path) = output {
                ui.monospace(path.display().to_string());
            } else {
                ui.weak("Choose an input to suggest an output path");
            }
            ui.checkbox(&mut files.overwrite, "Overwrite if exists");
        }

        if let Some(header) = &files.header {
            ui.add_space(8.0);
            match header {
                Ok(header) if self.tab == Tab::Inspect => inspect_header(ui, header),
                Ok(header) => {
                    ui.strong("Header preview (unverified)");
                    ui.label(format!(
                        "v{} · Argon2id: {} KiB, {} iterations, {} lanes · {}-byte chunks",
                        header.version,
                        header.m_cost_kib,
                        header.t_cost,
                        header.p_cost,
                        header.chunk_size,
                    ));
                }
                Err(error) => banner(ui, ERROR, &format!("Header error: {error}")),
            }
        }

        if self.tab != Tab::Inspect {
            ui.add_space(8.0);
            ui.separator();
            self.passphrases.show(ui, self.tab == Tab::Encrypt);
            if self.tab == Tab::Encrypt {
                self.params.show(ui);
            }
            ui.add_space(8.0);
            let label = RichText::new(self.tab.action_label()).strong();
            if ui
                .add(
                    egui::Button::new(label)
                        .fill(Color32::from_rgb(30, 80, 92))
                        .min_size(egui::vec2(0.0, 34.0)),
                )
                .clicked()
            {
                self.start(ui.ctx());
            }
        }
    }

    fn show_status(&self, ui: &mut egui::Ui) {
        if self.worker.is_some() {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label(RichText::new("Operation running…").color(ACCENT));
            });
        } else if let Some(status) = &self.status {
            match status {
                Status::Complete(Some(path)) => {
                    let action = if self.tab == Tab::Encrypt { "Encrypted" } else { "Decrypted" };
                    banner(ui, SUCCESS, &format!("{action} successfully.\n{}", path.display()));
                }
                Status::Complete(None) => banner(
                    ui,
                    SUCCESS,
                    "Archive verified. Every chunk’s Poly1305 tag passed. No plaintext was written to disk.",
                ),
                Status::ArchiveError(AegisError::AuthenticationFailed) if self.tab == Tab::Decrypt => {
                    banner(
                        ui,
                        ERROR,
                        "Authentication failed — wrong passphrase or file was tampered with. Zero plaintext written to the destination.",
                    );
                }
                Status::ArchiveError(error) => banner(ui, ERROR, &error.to_string()),
                Status::InputError(message) => banner(ui, ERROR, message),
            }
        }
    }
}

impl eframe::App for ArchiveApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.poll_worker();
        let busy = self.worker.is_some();
        let hovering = !busy && ctx.input(|input| !input.raw.hovered_files.is_empty());
        if !busy {
            let dropped = ctx.input(|input| input.raw.dropped_files.clone());
            match dropped.as_slice() {
                [] => {}
                [file] => match &file.path {
                    Some(path) => self.set_input(path.clone()),
                    None => {
                        self.status = Some(Status::InputError("Drop a local file with a path."))
                    }
                },
                _ => self.status = Some(Status::InputError("Drop one file at a time.")),
            }
        }

        egui::CentralPanel::default()
            .frame(egui::Frame::central_panel(&ctx.style()).inner_margin(16.0))
            .show(ctx, |ui| {
                ui.heading("Aegis Arc");
                ui.add_space(6.0);
                let previous_tab = self.tab;
                ui.add_enabled_ui(!busy, |ui| {
                    ui.horizontal(|ui| {
                        ui.selectable_value(&mut self.tab, Tab::Encrypt, "Encrypt");
                        ui.selectable_value(&mut self.tab, Tab::Decrypt, "Decrypt");
                        ui.selectable_value(&mut self.tab, Tab::Verify, "Verify");
                        ui.selectable_value(&mut self.tab, Tab::Inspect, "Inspect");
                    });
                });
                if self.tab != previous_tab {
                    self.passphrases.clear();
                    self.status = None;
                }
                ui.separator();
                ui.add_space(6.0);
                self.show_status(ui);
                egui::ScrollArea::vertical().show(ui, |ui| {
                    ui.add_enabled_ui(!busy, |ui| self.form(ui, hovering));
                });
            });
    }
}

fn banner(ui: &mut egui::Ui, color: Color32, message: &str) {
    egui::Frame::none()
        .fill(color.gamma_multiply(0.12))
        .stroke(egui::Stroke::new(1.0_f32, color.gamma_multiply(0.55)))
        .rounding(5.0)
        .inner_margin(8.0)
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.label(RichText::new(message).color(color));
        });
}

fn inspect_header(ui: &mut egui::Ui, header: &Header) {
    ui.strong(format!("{HEADER_SIZE}-byte archive header (unverified)"));
    let fields = [
        ("magic", String::from_utf8_lossy(&MAGIC).into_owned()),
        ("version", header.version.to_string()),
        ("kdf_id", header.kdf_id.to_string()),
        ("m_cost_kib", header.m_cost_kib.to_string()),
        ("t_cost", header.t_cost.to_string()),
        ("p_cost", header.p_cost.to_string()),
        ("chunk_size", header.chunk_size.to_string()),
        ("salt", hex(&header.salt)),
        ("nonce_prefix", hex(&header.nonce_prefix)),
    ];
    egui::Grid::new("archive_header")
        .striped(true)
        .spacing([24.0, 5.0])
        .show(ui, |ui| {
            for (name, value) in fields {
                ui.label(name);
                ui.monospace(value);
                ui.end_row();
            }
        });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encrypt_appends_archive_extension() {
        assert_eq!(
            suggested_output(Tab::Encrypt, Path::new("folder/report.txt")).unwrap(),
            Path::new("folder/report.txt.aarc")
        );
    }

    #[test]
    fn decrypt_strips_only_the_final_archive_extension() {
        for archive in ["report.txt.aarc", "report.txt.AARC"] {
            assert_eq!(
                suggested_output(Tab::Decrypt, Path::new(archive)).unwrap(),
                Path::new("report.txt")
            );
        }
        assert_eq!(
            suggested_output(Tab::Decrypt, Path::new("report.aarc.bak")).unwrap(),
            Path::new("report.aarc.bak.decrypted")
        );
        assert_eq!(
            suggested_output(Tab::Decrypt, Path::new(".aarc")).unwrap(),
            Path::new(".aarc.decrypted")
        );
    }

    #[test]
    fn hex_keeps_leading_zeroes() {
        assert_eq!(hex(&[0, 1, 0x0f, 0x37, 0xa0, 0xff]), "00010f37a0ff");
    }

    #[test]
    fn security_parameters_convert_ui_units_to_archive_units() {
        assert_eq!(
            SecurityParameters::default().options(),
            EncryptOptions::default()
        );
        let params = SecurityParameters {
            memory_mib: 512,
            iterations: 10,
            parallelism: 16,
            chunk_kib: 4096,
        };
        assert_eq!(
            params.options(),
            EncryptOptions {
                m_cost_kib: 524_288,
                t_cost: 10,
                p_cost: 16,
                chunk_size: 4_194_304,
            }
        );
    }

    #[test]
    fn matching_passphrases_are_transferred_and_cleared() {
        let mut fields = Passphrases {
            value: "sëcret".into(),
            confirmation: "sëcret".into(),
            show: true,
        };
        let worker_passphrase: Zeroizing<Vec<u8>> = fields.take(true).unwrap();
        assert_eq!(worker_passphrase.as_slice(), "sëcret".as_bytes());
        assert!(fields.value.is_empty());
        assert!(fields.confirmation.is_empty());
        assert!(!fields.show);
    }

    #[test]
    fn empty_and_mismatched_passphrases_are_rejected_and_cleared() {
        let cases = [
            ("", "", true, "Enter a passphrase."),
            ("key", "", true, "Confirm the passphrase."),
            ("key", "KEY", true, "Passphrases do not match."),
        ];
        for (value, confirmation, confirm, message) in cases {
            let mut fields = Passphrases {
                value: value.into(),
                confirmation: confirmation.into(),
                show: true,
            };
            assert_eq!(fields.take(confirm).unwrap_err(), message);
            assert!(fields.value.is_empty());
            assert!(fields.confirmation.is_empty());
            assert!(!fields.show);
        }
    }

    #[test]
    fn decrypt_and_verify_accept_empty_passphrases() {
        let mut fields = Passphrases::default();
        assert!(fields.take(false).unwrap().is_empty());
    }
}
