//! Questions a connection asks while signing in: a new or changed host key, a
//! password, a key passphrase, or a 2FA code.

use egui::{Align, Frame, Key, Layout, Margin, RichText};

use super::icons::{self, Icon};
use super::theme::*;
use super::widgets::{self as w, Kind};
use crate::backend::Backend;
use crate::ssh::{Answer, Prompt};

#[derive(Default)]
pub struct Prompts {
    current: Option<u64>,
    values: Vec<String>,
    remember: bool,
}

impl Prompts {
    pub fn ui(&mut self, ctx: &egui::Context, backend: &Backend) {
        let (id, prompt) = {
            let prompts = backend.prompts.lock();
            match prompts.front() {
                Some(p) => (p.id, p.prompt.clone()),
                None => {
                    self.current = None;
                    return;
                }
            }
        };
        if self.current != Some(id) {
            self.current = Some(id);
            let n = match &prompt {
                Prompt::KeyboardInteractive { prompts, .. } => prompts.len().max(1),
                _ => 1,
            };
            self.values = vec![String::new(); n];
            self.remember = true;
        }

        let mut answer: Option<Option<Answer>> = None;
        egui::Modal::new(egui::Id::unique("connect-prompt")).frame(Frame::popup(&ctx.global_style()).inner_margin(Margin::same(22))).show(ctx, |ui| {
            ui.set_width(420.0);
            let enter = ui.input(|i| i.key_pressed(Key::Enter));
            match &prompt {
                Prompt::HostKey { host, port, key_type, fingerprint, expected } => {
                    let changed = expected.is_some();
                    ui.horizontal(|ui| {
                        icons::show(ui, if changed { Icon::Alert } else { Icon::Key }, 20.0, if changed { DANGER } else { ACCENT_HOVER });
                        w::title(ui, if changed { "The host key has changed" } else { "New server" });
                    });
                    ui.add_space(6.0);
                    let text = if changed {
                        format!("{host}:{port} presents a different key than last time. This happens after a reinstall, but it can also mean someone is intercepting the connection. Only continue if you know why it changed.")
                    } else {
                        format!("This is the first connection to {host}:{port}. Check that the fingerprint matches the server's before you trust it.")
                    };
                    ui.add(egui::Label::new(RichText::new(text).color(TEXT_2)).wrap());
                    ui.add_space(12.0);
                    Frame::new().fill(BG).corner_radius(R).inner_margin(Margin::symmetric(12, 10)).show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.label(RichText::new(key_type).size(11.5).color(TEXT_3));
                        ui.add(egui::Label::new(RichText::new(fingerprint).font(mono(12.0)).color(TEXT)).wrap());
                        if let Some(old) = expected {
                            ui.add_space(6.0);
                            ui.label(RichText::new("Previously").size(11.5).color(TEXT_3));
                            ui.add(egui::Label::new(RichText::new(old).font(mono(12.0)).color(TEXT_3)).wrap());
                        }
                    });
                    ui.add_space(16.0);
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        let label = if changed { "Trust the new key" } else { "Trust and connect" };
                        let kind = if changed { Kind::Danger } else { Kind::Primary };
                        if w::button(ui, kind, None, label).clicked() || (enter && !changed) {
                            answer = Some(Some(Answer { accept: true, values: vec![], remember: true }));
                        }
                        if w::button(ui, Kind::Ghost, None, "Cancel").clicked() {
                            answer = Some(None);
                        }
                    });
                }
                Prompt::Password { target, retry } | Prompt::Passphrase { key_path: target, retry } => {
                    let is_pass = matches!(prompt, Prompt::Password { .. });
                    w::title(ui, if is_pass { "Password" } else { "Key passphrase" });
                    ui.add_space(4.0);
                    w::muted(ui, target);
                    if *retry {
                        ui.add_space(6.0);
                        ui.label(RichText::new(if is_pass { "That password was not accepted. Try again." } else { "That passphrase did not unlock the key." }).color(DANGER));
                    }
                    ui.add_space(12.0);
                    let r = w::password(ui, &mut self.values[0], if is_pass { "Password" } else { "Passphrase" }, ui.available_width());
                    if !r.has_focus() && !ui.ctx().memory(|m| m.focused().is_some()) {
                        r.request_focus();
                    }
                    ui.add_space(10.0);
                    ui.checkbox(&mut self.remember, RichText::new("Remember in the encrypted vault").color(TEXT_2));
                    ui.add_space(14.0);
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if w::button(ui, Kind::Primary, None, "Sign in").clicked() || enter {
                            answer = Some(Some(Answer { accept: true, values: self.values.clone(), remember: self.remember }));
                        }
                        if w::button(ui, Kind::Ghost, None, "Cancel").clicked() {
                            answer = Some(None);
                        }
                    });
                }
                Prompt::KeyboardInteractive { target, name, instructions, prompts } => {
                    w::title(ui, if name.is_empty() { "Verification" } else { name });
                    ui.add_space(4.0);
                    w::muted(ui, target);
                    if !instructions.trim().is_empty() {
                        ui.add_space(6.0);
                        ui.add(egui::Label::new(RichText::new(instructions).color(TEXT_2)).wrap());
                    }
                    ui.add_space(10.0);
                    for (i, p) in prompts.iter().enumerate() {
                        ui.label(RichText::new(p.text.trim()).size(12.0).color(TEXT_3));
                        let width = ui.available_width();
                        let r = if p.echo { w::input(ui, &mut self.values[i], "", width) } else { w::password(ui, &mut self.values[i], "", width) };
                        if i == 0 && !ui.ctx().memory(|m| m.focused().is_some()) {
                            r.request_focus();
                        }
                        ui.add_space(6.0);
                    }
                    let only_password = prompts.len() == 1 && !prompts[0].echo && prompts[0].text.to_lowercase().contains("password");
                    if only_password {
                        ui.checkbox(&mut self.remember, RichText::new("Remember in the encrypted vault").color(TEXT_2));
                    }
                    ui.add_space(12.0);
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if w::button(ui, Kind::Primary, None, "Continue").clicked() || enter {
                            answer = Some(Some(Answer { accept: true, values: self.values.clone(), remember: only_password && self.remember }));
                        }
                        if w::button(ui, Kind::Ghost, None, "Cancel").clicked() {
                            answer = Some(None);
                        }
                    });
                }
            }
        });
        if let Some(answer) = answer {
            backend.answer_prompt(id, answer);
            self.current = None;
            for v in &mut self.values {
                zeroize::Zeroize::zeroize(v);
            }
        }
    }
}
