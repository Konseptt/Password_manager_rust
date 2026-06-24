use crate::password_manager::{estimate_strength, GenOptions, PasswordManager};
use copypasta::{ClipboardContext, ClipboardProvider};
use eframe::egui::{self, RichText};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use zeroize::Zeroize;

/// Seconds before an auto-copied secret is wiped from the clipboard.
const CLIPBOARD_CLEAR_SECS: u64 = 30;

pub struct PasswordManagerApp {
    pm: Arc<Mutex<Option<PasswordManager>>>,

    // Login / vault state
    master_password: String,
    confirm_master: String,
    is_new_vault: bool,
    initialized: bool,

    // Store section
    website: String,
    username: String,
    password: String,

    // Retrieve section
    retrieve_website: String,
    retrieved_username: String,
    retrieved_password: String,
    show_retrieved_password: bool,

    // Generate section
    gen_length: String,
    gen_lower: bool,
    gen_upper: bool,
    gen_digits: bool,
    gen_symbols: bool,
    generated: String,

    // Vault list
    search: String,
    websites: Vec<String>,

    // CSV import/export
    csv_path_input: String,
    show_csv_input: bool,
    csv_export_path: String,

    // Change master password
    show_change_master: bool,
    new_master: String,
    new_master_confirm: String,

    // Status + clipboard
    message: String,
    message_is_error: bool,
    clipboard_clear_at: Option<Instant>,
}

impl Default for PasswordManagerApp {
    fn default() -> Self {
        let pm = PasswordManager::new("passwords.enc");
        let is_new_vault = pm.is_new_vault();
        Self {
            pm: Arc::new(Mutex::new(Some(pm))),
            master_password: String::new(),
            confirm_master: String::new(),
            is_new_vault,
            initialized: false,
            website: String::new(),
            username: String::new(),
            password: String::new(),
            retrieve_website: String::new(),
            retrieved_username: String::new(),
            retrieved_password: String::new(),
            show_retrieved_password: false,
            gen_length: "16".to_string(),
            gen_lower: true,
            gen_upper: true,
            gen_digits: true,
            gen_symbols: true,
            generated: String::new(),
            search: String::new(),
            websites: Vec::new(),
            csv_path_input: String::new(),
            show_csv_input: false,
            csv_export_path: "export.csv".to_string(),
            show_change_master: false,
            new_master: String::new(),
            new_master_confirm: String::new(),
            message: String::new(),
            message_is_error: false,
            clipboard_clear_at: None,
        }
    }
}

impl PasswordManagerApp {
    pub fn new(cc: &eframe::CreationContext<'_>) -> Self {
        let visuals = egui::Visuals {
            dark_mode: true,
            panel_fill: egui::Color32::from_rgb(32, 33, 36),
            window_fill: egui::Color32::from_rgb(40, 41, 45),
            faint_bg_color: egui::Color32::from_rgb(45, 46, 50),
            extreme_bg_color: egui::Color32::from_rgb(25, 26, 30),
            code_bg_color: egui::Color32::from_rgb(35, 36, 40),
            hyperlink_color: egui::Color32::from_rgb(90, 170, 255),
            ..Default::default()
        };
        cc.egui_ctx.set_visuals(visuals);
        Self::default()
    }
}

impl eframe::App for PasswordManagerApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.maybe_clear_clipboard(ctx);

        egui::CentralPanel::default().show(ctx, |ui| {
            egui::ScrollArea::vertical().show(ui, |ui| {
                ui.vertical_centered(|ui| {
                    if !self.initialized {
                        self.draw_login(ui);
                    } else {
                        self.render_main_interface(ui);
                    }

                    if !self.message.is_empty() {
                        ui.add_space(10.0);
                        let text_color = if self.message_is_error {
                            egui::Color32::from_rgb(255, 100, 100)
                        } else {
                            egui::Color32::from_rgb(100, 255, 100)
                        };
                        ui.label(RichText::new(&self.message).color(text_color));
                    }
                });
            });
        });
    }
}

impl PasswordManagerApp {
    fn set_message(&mut self, msg: impl Into<String>, is_error: bool) {
        self.message = msg.into();
        self.message_is_error = is_error;
    }

    fn draw_login(&mut self, ui: &mut egui::Ui) {
        let title = if self.is_new_vault {
            "Password Manager - Create Vault"
        } else {
            "Password Manager - Unlock"
        };
        ui.heading(RichText::new(title).size(24.0));
        ui.add_space(20.0);

        ui.horizontal(|ui| {
            ui.label(RichText::new("Master Password: ").size(16.0));
            let response = ui.add(
                egui::TextEdit::singleline(&mut self.master_password)
                    .password(true)
                    .desired_width(200.0),
            );
            if !self.is_new_vault
                && response.lost_focus()
                && ui.input(|i| i.key_pressed(egui::Key::Enter))
            {
                self.try_login();
            }
        });

        if self.is_new_vault {
            ui.horizontal(|ui| {
                ui.label(RichText::new("Confirm Password: ").size(16.0));
                ui.add(
                    egui::TextEdit::singleline(&mut self.confirm_master)
                        .password(true)
                        .desired_width(200.0),
                );
            });
            ui.add_space(4.0);
            ui.label(
                RichText::new("This password cannot be recovered. Choose at least 8 characters.")
                    .size(12.0)
                    .color(egui::Color32::from_rgb(180, 180, 90)),
            );
        }

        ui.add_space(8.0);
        let button_label = if self.is_new_vault { "Create Vault" } else { "Unlock" };
        if ui.button(RichText::new(button_label).size(16.0)).clicked() {
            self.try_login();
        }
    }

    fn render_main_interface(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.heading(RichText::new("Password Manager").size(24.0));
        });
        ui.label(
            RichText::new(format!("{} entr{} stored", self.websites.len(),
                if self.websites.len() == 1 { "y" } else { "ies" }))
                .size(13.0)
                .color(egui::Color32::GRAY),
        );
        ui.add_space(12.0);

        self.draw_store_section(ui);
        ui.add_space(10.0);
        self.draw_retrieve_section(ui);
        ui.add_space(10.0);
        self.draw_vault_list_section(ui);
        ui.add_space(10.0);
        self.draw_generate_section(ui);
        ui.add_space(10.0);
        self.draw_import_export_section(ui);
        ui.add_space(10.0);
        self.draw_settings_section(ui);
    }

    fn try_login(&mut self) {
        if self.master_password.is_empty() {
            self.set_message("Master password cannot be empty", true);
            return;
        }
        if self.is_new_vault {
            if self.master_password != self.confirm_master {
                self.set_message("Passwords do not match", true);
                return;
            }
            if self.master_password.len() < 8 {
                self.set_message("Use at least 8 characters for the master password", true);
                return;
            }
        }

        let outcome = {
            let mut guard = self.pm.lock().unwrap();
            guard
                .as_mut()
                .map(|pm| pm.initialize(&self.master_password))
        };

        match outcome {
            Some(Ok(())) => {
                self.initialized = true;
                self.set_message("Vault unlocked", false);
                self.refresh_websites();
            }
            Some(Err(e)) => self.set_message(format!("Error: {}", e), true),
            None => self.set_message("Vault unavailable", true),
        }

        self.master_password.zeroize();
        self.confirm_master.zeroize();
    }

    fn refresh_websites(&mut self) {
        if let Some(pm) = self.pm.lock().unwrap().as_ref() {
            self.websites = pm.list_websites();
        }
    }

    fn draw_store_section(&mut self, ui: &mut egui::Ui) {
        ui.group(|ui| {
            ui.heading(RichText::new("Store Password").size(18.0));
            ui.add_space(5.0);

            ui.horizontal(|ui| {
                ui.label(RichText::new("Website:").size(16.0));
                ui.text_edit_singleline(&mut self.website);
            });
            ui.horizontal(|ui| {
                ui.label(RichText::new("Username:").size(16.0));
                ui.text_edit_singleline(&mut self.username);
            });
            ui.horizontal(|ui| {
                ui.label(RichText::new("Password:").size(16.0));
                ui.add(
                    egui::TextEdit::singleline(&mut self.password)
                        .password(true)
                        .desired_width(200.0),
                );
            });

            if !self.password.is_empty() {
                let (bits, label) = estimate_strength(&self.password);
                ui.label(
                    RichText::new(format!("Strength: {} (~{:.0} bits)", label, bits))
                        .size(12.0)
                        .color(strength_color(label)),
                );
            }

            ui.horizontal(|ui| {
                if ui.button(RichText::new("Store Password").size(16.0)).clicked() {
                    self.store_current_password();
                }
                if ui.button(RichText::new("Use Generated").size(14.0)).clicked() {
                    if self.generated.is_empty() {
                        self.set_message("Generate a password first", true);
                    } else {
                        self.password = self.generated.clone();
                    }
                }
            });
        });
    }

    fn store_current_password(&mut self) {
        if self.website.trim().is_empty() {
            self.set_message("Website cannot be empty", true);
            return;
        }
        let website = self.website.trim().to_string();
        let outcome = {
            let mut guard = self.pm.lock().unwrap();
            guard
                .as_mut()
                .map(|pm| pm.store_password(&website, &self.username, &self.password))
        };
        match outcome {
            Some(Ok(())) => {
                self.set_message("Password stored", false);
                self.password.zeroize();
                self.username.clear();
                self.refresh_websites();
            }
            Some(Err(e)) => self.set_message(format!("Error: {}", e), true),
            None => {}
        }
    }

    fn draw_retrieve_section(&mut self, ui: &mut egui::Ui) {
        ui.group(|ui| {
            ui.heading(RichText::new("Retrieve Password").size(18.0));
            ui.add_space(5.0);

            let mut trigger = false;
            ui.horizontal(|ui| {
                ui.label(RichText::new("Website:").size(16.0));
                let response = ui.text_edit_singleline(&mut self.retrieve_website);
                if response.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                    trigger = true;
                }
                if ui.button(RichText::new("Retrieve").size(16.0)).clicked() {
                    trigger = true;
                }
            });
            if trigger {
                self.retrieve_password();
            }

            if !self.retrieved_username.is_empty() {
                ui.add_space(5.0);
                ui.horizontal(|ui| {
                    ui.label(RichText::new("Username:").size(16.0).color(egui::Color32::LIGHT_BLUE));
                    ui.label(RichText::new(&self.retrieved_username).size(16.0));
                    if ui.button("Copy").clicked() {
                        let u = self.retrieved_username.clone();
                        self.copy_value(u, "Username copied to clipboard");
                    }
                });
                ui.horizontal(|ui| {
                    ui.label(RichText::new("Password:").size(16.0).color(egui::Color32::LIGHT_BLUE));
                    let shown = if self.show_retrieved_password {
                        self.retrieved_password.clone()
                    } else {
                        "•".repeat(self.retrieved_password.chars().count().max(1))
                    };
                    ui.label(RichText::new(shown).size(16.0));
                    let toggle = if self.show_retrieved_password { "Hide" } else { "Show" };
                    if ui.button(toggle).clicked() {
                        self.show_retrieved_password = !self.show_retrieved_password;
                    }
                    if ui.button("Copy").clicked() {
                        let p = self.retrieved_password.clone();
                        self.copy_value(p, "Password copied to clipboard");
                    }
                });
            }
        });
    }

    fn retrieve_password(&mut self) {
        let target = self.retrieve_website.trim().to_string();
        if target.is_empty() {
            self.set_message("Enter a website to retrieve", true);
            return;
        }
        let outcome = {
            let guard = self.pm.lock().unwrap();
            guard.as_ref().map(|pm| pm.get_password(&target))
        };
        match outcome {
            Some(Ok((username, password))) => {
                self.retrieved_username = username;
                self.retrieved_password = password.clone();
                self.show_retrieved_password = false;
                self.copy_value(password, "Password retrieved and copied to clipboard");
            }
            Some(Err(e)) => self.set_message(format!("Error: {}", e), true),
            None => {}
        }
    }

    fn draw_vault_list_section(&mut self, ui: &mut egui::Ui) {
        ui.group(|ui| {
            ui.heading(RichText::new("Saved Entries").size(18.0));
            ui.add_space(5.0);

            ui.horizontal(|ui| {
                ui.label(RichText::new("Search:").size(15.0));
                ui.text_edit_singleline(&mut self.search);
            });
            ui.add_space(4.0);

            if self.websites.is_empty() {
                ui.label(RichText::new("No entries yet.").size(14.0).color(egui::Color32::GRAY));
                return;
            }

            let needle = self.search.trim().to_lowercase();
            let sites = self.websites.clone();
            egui::ScrollArea::vertical()
                .max_height(160.0)
                .auto_shrink([false, true])
                .show(ui, |ui| {
                    for site in sites.iter() {
                        if !needle.is_empty() && !site.to_lowercase().contains(&needle) {
                            continue;
                        }
                        ui.horizontal(|ui| {
                            ui.label(RichText::new(site).size(15.0));
                            if ui.button("Copy").clicked() {
                                self.copy_password_for(site);
                            }
                            if ui.button("Fill").clicked() {
                                self.retrieve_website = site.clone();
                                self.retrieve_password();
                            }
                            if ui.button("Delete").clicked() {
                                self.delete_website(site);
                            }
                        });
                    }
                });
        });
    }

    fn copy_password_for(&mut self, website: &str) {
        let outcome = {
            let guard = self.pm.lock().unwrap();
            guard.as_ref().map(|pm| pm.get_password(website))
        };
        match outcome {
            Some(Ok((_, password))) => self.copy_value(password, "Password copied to clipboard"),
            Some(Err(e)) => self.set_message(format!("Error: {}", e), true),
            None => {}
        }
    }

    fn delete_website(&mut self, website: &str) {
        let outcome = {
            let mut guard = self.pm.lock().unwrap();
            guard.as_mut().map(|pm| pm.delete_password(website))
        };
        match outcome {
            Some(Ok(())) => {
                self.set_message(format!("Deleted {}", website), false);
                if self.retrieve_website == website {
                    self.retrieved_username.clear();
                    self.retrieved_password.clear();
                }
                self.refresh_websites();
            }
            Some(Err(e)) => self.set_message(format!("Error: {}", e), true),
            None => {}
        }
    }

    fn draw_generate_section(&mut self, ui: &mut egui::Ui) {
        ui.group(|ui| {
            ui.heading(RichText::new("Generate Password").size(18.0));
            ui.add_space(5.0);

            ui.horizontal(|ui| {
                ui.label(RichText::new("Length:").size(16.0));
                ui.add(egui::TextEdit::singleline(&mut self.gen_length).desired_width(60.0));
                if ui.button(RichText::new("Generate").size(16.0)).clicked() {
                    self.generate();
                }
            });
            ui.horizontal(|ui| {
                ui.checkbox(&mut self.gen_lower, "a-z");
                ui.checkbox(&mut self.gen_upper, "A-Z");
                ui.checkbox(&mut self.gen_digits, "0-9");
                ui.checkbox(&mut self.gen_symbols, "!@#");
            });

            if !self.generated.is_empty() {
                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    ui.label(RichText::new(&self.generated).size(15.0).monospace());
                    if ui.button("Copy").clicked() {
                        let g = self.generated.clone();
                        self.copy_value(g, "Password copied to clipboard");
                    }
                });
                let (bits, label) = estimate_strength(&self.generated);
                ui.label(
                    RichText::new(format!("Strength: {} (~{:.0} bits)", label, bits))
                        .size(12.0)
                        .color(strength_color(label)),
                );
            }
        });
    }

    fn generate(&mut self) {
        let length = self
            .gen_length
            .trim()
            .parse::<usize>()
            .unwrap_or(16)
            .clamp(1, 256);
        self.gen_length = length.to_string();
        let opts = GenOptions {
            length,
            lowercase: self.gen_lower,
            uppercase: self.gen_upper,
            digits: self.gen_digits,
            symbols: self.gen_symbols,
        };
        let outcome = {
            let guard = self.pm.lock().unwrap();
            guard.as_ref().map(|pm| pm.generate_password_with(&opts))
        };
        match outcome {
            Some(Ok(pw)) => {
                self.generated = pw.clone();
                self.copy_value(pw, "Password generated and copied to clipboard");
            }
            Some(Err(e)) => self.set_message(format!("Error: {}", e), true),
            None => {}
        }
    }

    fn draw_import_export_section(&mut self, ui: &mut egui::Ui) {
        ui.group(|ui| {
            ui.heading(RichText::new("Import / Export").size(18.0));
            ui.add_space(5.0);

            ui.horizontal(|ui| {
                if ui.button(RichText::new("Import from CSV").size(16.0)).clicked() {
                    self.show_csv_input = !self.show_csv_input;
                    if self.show_csv_input {
                        self.set_message("Enter the path to a CSV file to import", false);
                    }
                }
            });

            if self.show_csv_input {
                ui.horizontal(|ui| {
                    ui.label(RichText::new("CSV Path:").size(15.0));
                    ui.text_edit_singleline(&mut self.csv_path_input);
                });
                ui.horizontal(|ui| {
                    if ui.button(RichText::new("Load").size(15.0)).clicked() {
                        self.do_import();
                    }
                    if ui.button(RichText::new("Cancel").size(15.0)).clicked() {
                        self.show_csv_input = false;
                        self.csv_path_input.clear();
                    }
                });
            }

            ui.add_space(6.0);
            ui.separator();
            ui.add_space(6.0);

            ui.horizontal(|ui| {
                ui.label(RichText::new("Export to:").size(15.0));
                ui.text_edit_singleline(&mut self.csv_export_path);
                if ui.button(RichText::new("Export CSV").size(15.0)).clicked() {
                    self.do_export();
                }
            });
            ui.label(
                RichText::new("Export writes plaintext credentials. Handle the file with care.")
                    .size(11.0)
                    .color(egui::Color32::from_rgb(180, 180, 90)),
            );
        });
    }

    fn do_import(&mut self) {
        let path = self.csv_path_input.trim().to_string();
        if path.is_empty() || !std::path::Path::new(&path).exists() {
            self.set_message("CSV file does not exist", true);
            return;
        }
        let outcome = {
            let mut guard = self.pm.lock().unwrap();
            guard.as_mut().map(|pm| pm.import_from_csv(&path))
        };
        match outcome {
            Some(Ok(n)) => {
                self.set_message(format!("Imported {} entries", n), false);
                self.show_csv_input = false;
                self.csv_path_input.clear();
                self.refresh_websites();
            }
            Some(Err(e)) => self.set_message(format!("Error importing CSV: {}", e), true),
            None => {}
        }
    }

    fn do_export(&mut self) {
        let path = {
            let p = self.csv_export_path.trim();
            if p.is_empty() { "export.csv".to_string() } else { p.to_string() }
        };
        let outcome = {
            let guard = self.pm.lock().unwrap();
            guard.as_ref().map(|pm| pm.export_to_csv(&path))
        };
        match outcome {
            Some(Ok(n)) => self.set_message(format!("Exported {} entries to {}", n, path), false),
            Some(Err(e)) => self.set_message(format!("Error exporting CSV: {}", e), true),
            None => {}
        }
    }

    fn draw_settings_section(&mut self, ui: &mut egui::Ui) {
        ui.group(|ui| {
            ui.heading(RichText::new("Settings").size(18.0));
            ui.add_space(5.0);

            ui.horizontal(|ui| {
                if ui.button(RichText::new("Change Master Password").size(15.0)).clicked() {
                    self.show_change_master = !self.show_change_master;
                }
                if ui.button(RichText::new("Lock Vault").size(15.0)).clicked() {
                    self.logout();
                }
            });

            if self.show_change_master {
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    ui.label(RichText::new("New:").size(15.0));
                    ui.add(
                        egui::TextEdit::singleline(&mut self.new_master)
                            .password(true)
                            .desired_width(180.0),
                    );
                });
                ui.horizontal(|ui| {
                    ui.label(RichText::new("Confirm:").size(15.0));
                    ui.add(
                        egui::TextEdit::singleline(&mut self.new_master_confirm)
                            .password(true)
                            .desired_width(180.0),
                    );
                });
                if ui.button(RichText::new("Apply").size(15.0)).clicked() {
                    self.do_change_master();
                }
            }
        });
    }

    fn do_change_master(&mut self) {
        if self.new_master.len() < 8 {
            self.set_message("New master password must be at least 8 characters", true);
            return;
        }
        if self.new_master != self.new_master_confirm {
            self.set_message("New passwords do not match", true);
            return;
        }
        let outcome = {
            let mut guard = self.pm.lock().unwrap();
            guard.as_mut().map(|pm| pm.change_master_password(&self.new_master))
        };
        match outcome {
            Some(Ok(())) => {
                self.set_message("Master password changed", false);
                self.show_change_master = false;
            }
            Some(Err(e)) => self.set_message(format!("Error: {}", e), true),
            None => {}
        }
        self.new_master.zeroize();
        self.new_master_confirm.zeroize();
    }

    fn logout(&mut self) {
        if let Some(pm) = self.pm.lock().unwrap().as_mut() {
            pm.lock();
        }
        self.is_new_vault = false;
        self.initialized = false;
        self.show_change_master = false;
        self.show_csv_input = false;
        self.retrieved_username.clear();
        self.retrieved_password.zeroize();
        self.username.clear();
        self.password.zeroize();
        self.generated.zeroize();
        self.master_password.zeroize();
        self.confirm_master.zeroize();
        self.set_message("Vault locked", false);
    }

    fn copy_value(&mut self, value: String, success: &str) {
        let result = (|| -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
            let mut ctx = ClipboardContext::new()?;
            ctx.set_contents(value)?;
            Ok(())
        })();
        match result {
            Ok(()) => {
                self.set_message(success, false);
                self.clipboard_clear_at =
                    Some(Instant::now() + Duration::from_secs(CLIPBOARD_CLEAR_SECS));
            }
            Err(e) => self.set_message(format!("Clipboard copy failed: {}", e), true),
        }
    }

    fn maybe_clear_clipboard(&mut self, ctx: &egui::Context) {
        if let Some(at) = self.clipboard_clear_at {
            if Instant::now() >= at {
                if let Ok(mut c) = ClipboardContext::new() {
                    let _ = c.set_contents(String::new());
                }
                self.clipboard_clear_at = None;
                self.set_message("Clipboard cleared for security", false);
            } else {
                // Wake the UI up so the clear happens even while idle.
                ctx.request_repaint_after(Duration::from_millis(500));
            }
        }
    }
}

fn strength_color(label: &str) -> egui::Color32 {
    match label {
        "Weak" => egui::Color32::from_rgb(255, 100, 100),
        "Fair" => egui::Color32::from_rgb(230, 180, 80),
        "Strong" => egui::Color32::from_rgb(120, 220, 120),
        "Very strong" => egui::Color32::from_rgb(90, 200, 255),
        _ => egui::Color32::GRAY,
    }
}
