//! Organization: OU tree with object counts, create/rename/delete OUs,
//! join delegation, GPO links and moving objects between OUs.

use std::collections::BTreeSet;

use adctl_core::dn;
use adctl_core::*;

use super::widgets;
use super::{App, Msg, Refresh};

#[derive(Default)]
pub struct OrgState {
    pub org: Option<Organization>,
    pub loading: bool,
    pub error: Option<String>,
    /// Selected container (relative DN); `None` = the domain root.
    pub selected: Option<String>,
    pub new_name: String,
    pub new_description: String,
    pub new_linux: bool,
    pub new_windows: bool,
    pub rename: String,
    pub link_gpo: String,
    pub link_enforced: bool,
    pub checked: BTreeSet<(String, String)>,
    pub move_target: String,
    pub confirm_delete: bool,
}

enum Action {
    Create(CreateOuRequest),
    Rename(String, String),
    Delete(String),
    Delegate(String, &'static str),
    Link(String, GpoLinkRequest),
    Unlink(String, String),
    Move(MoveObjectsRequest),
}

/// `OU=Linux,OU=Computers` → `Computers / Linux`.
pub fn path_label(rel: &str) -> String {
    match dn::parse_rel_dn(rel) {
        Ok(r) if !r.is_empty() => r
            .iter()
            .rev()
            .map(|x| x.value.as_str())
            .collect::<Vec<_>>()
            .join(" / "),
        _ => "(domain root)".into(),
    }
}

/// Containers objects may be put into, for combo boxes on other screens.
pub fn usable_ous(org: &Organization, ous_only: bool) -> Vec<String> {
    let mut v: Vec<String> = org
        .ous
        .iter()
        .filter(|o| o.usable && (!ous_only || o.kind == ContainerKind::Ou))
        .map(|o| o.rel.clone())
        .collect();
    v.sort_by_key(|r| path_label(r).to_lowercase());
    v
}

/// A combo box over the usable OUs; an empty value means "the default".
pub fn ou_combo(
    ui: &mut egui::Ui,
    id: &str,
    org: Option<&Organization>,
    ous_only: bool,
    value: &mut String,
    default_label: &str,
) {
    egui::ComboBox::from_id_salt(id)
        .selected_text(if value.is_empty() {
            default_label.to_string()
        } else {
            path_label(value)
        })
        .width(220.0)
        .show_ui(ui, |ui| {
            ui.selectable_value(value, String::new(), default_label);
            if let Some(o) = org {
                for rel in usable_ous(o, ous_only) {
                    let label = path_label(&rel);
                    ui.selectable_value(value, rel, label);
                }
            }
        });
}

fn counts(c: &ObjectCounts) -> String {
    let mut v = Vec::new();
    for (n, what) in [
        (c.users, "users"),
        (c.groups, "groups"),
        (c.computers, "computers"),
    ] {
        if n > 0 {
            v.push(format!("{n} {what}"));
        }
    }
    if v.is_empty() {
        "empty".into()
    } else {
        v.join(", ")
    }
}

impl App {
    pub fn load_org(&mut self) {
        let Some(c) = self.client() else { return };
        self.org.loading = true;
        self.spawn(async move { Msg::Org(Box::new(c.organization().await)) });
    }

    pub fn on_org(&mut self, res: Result<Organization, adctl_gui::Error>) {
        self.org.loading = false;
        match res {
            Ok(o) => {
                if let Some(sel) = &self.org.selected {
                    if o.ou(sel).is_none() {
                        self.org.selected = None;
                    }
                }
                self.org.checked.clear();
                self.org.org = Some(o);
                self.org.error = None;
            }
            Err(e) => {
                self.org.error = Some(e.to_string());
                self.report("loading the organization", &e);
            }
        }
    }

    pub fn ui_org(&mut self, ui: &mut egui::Ui) {
        if widgets::header(ui, "Organization", self.org.loading) {
            self.load_org();
        }
        widgets::error_line(ui, &self.org.error);
        let can_write = self.can_write();
        let mut actions: Vec<Action> = Vec::new();
        let Some(org) = self.org.org.clone() else {
            if !self.org.loading {
                ui.label("No data yet.");
            }
            return;
        };
        let selected = self.org.selected.clone();
        let mut new_selected: Option<Option<String>> = None;
        let items: Vec<(String, OrgUnit)> =
            org.ous.iter().map(|o| (o.rel.clone(), o.clone())).collect();
        let flat = dn::flatten(&dn::build_tree(&items));

        ui.columns(2, |cols| {
            // ---- left: the tree ------------------------------------------------
            let ui = &mut cols[0];
            egui::ScrollArea::vertical()
                .id_salt("org_tree")
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    if ui
                        .selectable_label(selected.is_none(), format!("{} (domain root)", org.domain))
                        .clicked()
                    {
                        new_selected = Some(None);
                    }
                    for n in &flat {
                        let o = &n.item;
                        ui.horizontal(|ui| {
                            ui.add_space(14.0 * (n.depth as f32 + 1.0));
                            let is_sel = selected.as_deref().is_some_and(|s| dn::same_rel_dn(s, &o.rel));
                            if ui.selectable_label(is_sel, &o.name).clicked() {
                                new_selected = Some(Some(o.rel.clone()));
                            }
                            if o.system {
                                ui.label(egui::RichText::new("system").small().color(widgets::MUTED));
                            } else if o.protected {
                                ui.label(egui::RichText::new("protected").small().color(widgets::WARN));
                            }
                            if o.team.is_some() {
                                ui.label(egui::RichText::new("team").small().color(widgets::OK));
                            }
                            if !o.gp_links.is_empty() {
                                ui.label(
                                    egui::RichText::new(format!("{} GPO", o.gp_links.len()))
                                        .small()
                                        .color(widgets::MUTED),
                                );
                            }
                            ui.label(egui::RichText::new(counts(&o.counts)).small().color(widgets::MUTED));
                        });
                    }
                });

            // ---- right: the selected container -------------------------------------
            let ui = &mut cols[1];
            let sel_ou = selected.as_deref().and_then(|s| org.ou(s)).cloned();
            let sel_rel = sel_ou.as_ref().map(|o| o.rel.clone()).unwrap_or_default();
            egui::ScrollArea::vertical()
                .id_salt("org_detail")
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    match &sel_ou {
                        Some(o) => {
                            ui.heading(&o.name);
                            ui.label(egui::RichText::new(&o.rel).monospace());
                            if !o.description.is_empty() {
                                ui.label(&o.description);
                            }
                            if o.kind == ContainerKind::Ou {
                                ui.label(if o.join_delegations.is_empty() {
                                    "Machine joins: no join account is delegated here".to_string()
                                } else {
                                    format!("Machine joins: {}", o.join_delegations.join(", "))
                                });
                            }
                            if o.system {
                                ui.colored_label(widgets::MUTED, "System container: cannot be renamed, moved or deleted.");
                            } else {
                                ui.add_enabled_ui(can_write && !o.protected, |ui| {
                                    ui.horizontal(|ui| {
                                        ui.label("Rename to");
                                        ui.add(egui::TextEdit::singleline(&mut self.org.rename).desired_width(160.0));
                                        if ui
                                            .add_enabled(!self.org.rename.trim().is_empty(), egui::Button::new("Rename"))
                                            .clicked()
                                        {
                                            actions.push(Action::Rename(o.rel.clone(), self.org.rename.trim().to_string()));
                                            self.org.rename.clear();
                                        }
                                    });
                                    ui.horizontal(|ui| {
                                        let empty = o.counts.total() == 0;
                                        ui.checkbox(&mut self.org.confirm_delete, "confirm");
                                        if ui
                                            .add_enabled(empty && self.org.confirm_delete, egui::Button::new("Delete empty OU"))
                                            .on_disabled_hover_text("Only an empty OU can be deleted; tick confirm first")
                                            .clicked()
                                        {
                                            actions.push(Action::Delete(o.rel.clone()));
                                            self.org.confirm_delete = false;
                                        }
                                    });
                                });
                                ui.add_enabled_ui(can_write, |ui| {
                                    ui.horizontal(|ui| {
                                        if !o.join_delegations.contains(&org.defaults.linux_join_account)
                                            && ui.button("Allow Linux joins").clicked()
                                        {
                                            actions.push(Action::Delegate(o.rel.clone(), "linux"));
                                        }
                                        if !o.join_delegations.contains(&org.defaults.windows_join_account)
                                            && ui.button("Allow Windows joins").clicked()
                                        {
                                            actions.push(Action::Delegate(o.rel.clone(), "windows"));
                                        }
                                    });
                                });
                            }
                        }
                        None => {
                            ui.heading(format!("{} (domain root)", org.domain));
                            ui.label("GPOs linked here apply to the whole domain.");
                        }
                    }
                    ui.separator();

                    // new OU below the selection (or at the root)
                    let can_parent = sel_ou.as_ref().is_none_or(|o| o.kind == ContainerKind::Ou && o.usable);
                    ui.add_enabled_ui(can_write && can_parent, |ui| {
                        egui::CollapsingHeader::new(format!("New OU in {}", path_label(&sel_rel)))
                            .default_open(false)
                            .show(ui, |ui| {
                                ui.horizontal(|ui| {
                                    ui.label("Name");
                                    ui.add(egui::TextEdit::singleline(&mut self.org.new_name).hint_text("ProdApps").desired_width(150.0));
                                    ui.label("Description");
                                    ui.add(egui::TextEdit::singleline(&mut self.org.new_description).desired_width(200.0));
                                });
                                ui.horizontal(|ui| {
                                    ui.checkbox(&mut self.org.new_linux, "Linux servers join here");
                                    ui.checkbox(&mut self.org.new_windows, "Windows machines join here");
                                    if ui
                                        .add_enabled(!self.org.new_name.trim().is_empty(), egui::Button::new("Create OU"))
                                        .clicked()
                                    {
                                        actions.push(Action::Create(CreateOuRequest {
                                            name: self.org.new_name.trim().to_string(),
                                            parent: sel_rel.clone(),
                                            description: self.org.new_description.trim().to_string(),
                                            delegate_linux_join: self.org.new_linux,
                                            delegate_windows_join: self.org.new_windows,
                                        }));
                                        self.org.new_name.clear();
                                        self.org.new_description.clear();
                                    }
                                });
                            });
                    });

                    // GPO links (OUs and the root)
                    if sel_ou.as_ref().is_none_or(|o| o.kind == ContainerKind::Ou) {
                        let links = sel_ou.as_ref().map(|o| o.gp_links.clone()).unwrap_or_else(|| org.domain_links.clone());
                        ui.add_space(6.0);
                        ui.strong(format!("Group Policy links ({})", links.len()));
                        ui.small("Windows only. adctl changes the link (gPLink); create and edit GPOs in GPMC.");
                        for l in &links {
                            ui.horizontal(|ui| {
                                ui.label(&l.name);
                                if l.enforced {
                                    ui.colored_label(widgets::OK, "enforced");
                                }
                                if l.disabled {
                                    ui.colored_label(widgets::WARN, "link disabled");
                                }
                                if l.missing {
                                    ui.colored_label(widgets::ERROR, "GPO deleted");
                                }
                                ui.add_enabled_ui(can_write, |ui| {
                                    if !l.missing && ui.small_button(if l.enforced { "Stop enforcing" } else { "Enforce" }).clicked() {
                                        actions.push(Action::Link(
                                            sel_rel.clone(),
                                            GpoLinkRequest { gpo: l.gpo.clone(), enforced: !l.enforced, disabled: l.disabled },
                                        ));
                                    }
                                    if !l.missing && ui.small_button(if l.disabled { "Enable link" } else { "Disable link" }).clicked() {
                                        actions.push(Action::Link(
                                            sel_rel.clone(),
                                            GpoLinkRequest { gpo: l.gpo.clone(), enforced: l.enforced, disabled: !l.disabled },
                                        ));
                                    }
                                    if ui.small_button("Unlink").clicked() {
                                        actions.push(Action::Unlink(sel_rel.clone(), l.gpo.clone()));
                                    }
                                });
                            });
                        }
                        ui.add_enabled_ui(can_write && !org.gpos.is_empty(), |ui| {
                            ui.horizontal(|ui| {
                                let current = org
                                    .gpos
                                    .iter()
                                    .find(|g| g.guid == self.org.link_gpo)
                                    .map(|g| g.name.clone())
                                    .unwrap_or_else(|| "choose a GPO…".into());
                                egui::ComboBox::from_id_salt("link_gpo").selected_text(current).width(220.0).show_ui(ui, |ui| {
                                    for g in &org.gpos {
                                        ui.selectable_value(&mut self.org.link_gpo, g.guid.clone(), &g.name);
                                    }
                                });
                                ui.checkbox(&mut self.org.link_enforced, "enforced");
                                if ui.add_enabled(!self.org.link_gpo.is_empty(), egui::Button::new("Link GPO")).clicked() {
                                    actions.push(Action::Link(
                                        sel_rel.clone(),
                                        GpoLinkRequest { gpo: self.org.link_gpo.clone(), enforced: self.org.link_enforced, disabled: false },
                                    ));
                                }
                            });
                        });
                    }

                    // objects + move
                    if let Some(o) = &sel_ou {
                        let objs: Vec<&OrgObject> = org.objects.iter().filter(|x| dn::same_rel_dn(&x.ou, &o.rel)).collect();
                        ui.add_space(6.0);
                        ui.strong(format!("Objects ({})", objs.len()));
                        for x in &objs {
                            ui.horizontal(|ui| {
                                let key = (x.kind.as_str().to_string(), x.name.clone());
                                let mut on = self.org.checked.contains(&key);
                                if ui.add_enabled(can_write && !x.system, egui::Checkbox::new(&mut on, "")).changed() {
                                    if on {
                                        self.org.checked.insert(key);
                                    } else {
                                        self.org.checked.remove(&key);
                                    }
                                }
                                ui.label(&x.name);
                                ui.label(egui::RichText::new(x.kind.as_str()).small().color(widgets::MUTED));
                                if x.system {
                                    ui.label(egui::RichText::new("built-in").small().color(widgets::MUTED));
                                }
                            });
                        }
                        if !objs.is_empty() {
                            ui.add_enabled_ui(can_write, |ui| {
                                ui.horizontal(|ui| {
                                    ui.label("Move selected to");
                                    ou_combo(ui, "org_move_target", Some(&org), false, &mut self.org.move_target, "choose an OU…");
                                    let ready = !self.org.checked.is_empty() && !self.org.move_target.is_empty();
                                    if ui.add_enabled(ready, egui::Button::new("Move")).clicked() {
                                        for kind in [ObjectKind::User, ObjectKind::Group, ObjectKind::Computer] {
                                            let names: Vec<String> = self
                                                .org
                                                .checked
                                                .iter()
                                                .filter(|(k, _)| k == kind.as_str())
                                                .map(|(_, n)| n.clone())
                                                .collect();
                                            if !names.is_empty() {
                                                actions.push(Action::Move(MoveObjectsRequest {
                                                    kind,
                                                    names,
                                                    target: self.org.move_target.clone(),
                                                    new_ou: None,
                                                }));
                                            }
                                        }
                                    }
                                });
                            });
                        }
                    }
                });
        });

        if let Some(s) = new_selected {
            self.org.selected = s;
            self.org.checked.clear();
            self.org.confirm_delete = false;
            self.org.rename.clear();
        }
        for a in actions {
            let Some(c) = self.client() else { break };
            match a {
                Action::Create(req) => {
                    let what = format!("create OU {}", req.name);
                    self.spawn(async move {
                        let result = c.create_ou(&req).await.map(|r| Ok {
                            ok: true,
                            messages: r.messages,
                            changed: r.changed,
                        });
                        Msg::Mutated {
                            what,
                            result,
                            refresh: Refresh::Org,
                        }
                    });
                }
                Action::Rename(rel, name) => {
                    let what = format!("rename {rel}");
                    self.org.selected = None;
                    self.spawn(async move {
                        let req = UpdateOuRequest {
                            name: Some(name),
                            ..Default::default()
                        };
                        let result = c.update_ou(&rel, &req).await.map(|r| Ok {
                            ok: true,
                            messages: r.messages,
                            changed: r.changed,
                        });
                        Msg::Mutated {
                            what,
                            result,
                            refresh: Refresh::Org,
                        }
                    });
                }
                Action::Delete(rel) => self.spawn(async move {
                    let result = c.delete_ou(&rel).await;
                    Msg::Mutated {
                        what: format!("delete {rel}"),
                        result,
                        refresh: Refresh::Org,
                    }
                }),
                Action::Delegate(rel, purpose) => self.spawn(async move {
                    let result = c.delegate_ou(&rel, purpose).await;
                    Msg::Mutated {
                        what: format!("{purpose} join delegation on {rel}"),
                        result,
                        refresh: Refresh::Org,
                    }
                }),
                Action::Link(rel, req) => self.spawn(async move {
                    let result = c.link_gpo(&rel, &req).await;
                    Msg::Mutated {
                        what: format!("GPO link on {}", path_label(&rel)),
                        result,
                        refresh: Refresh::Org,
                    }
                }),
                Action::Unlink(rel, guid) => self.spawn(async move {
                    let result = c.unlink_gpo(&rel, &guid).await;
                    Msg::Mutated {
                        what: format!("unlink GPO from {}", path_label(&rel)),
                        result,
                        refresh: Refresh::Org,
                    }
                }),
                Action::Move(req) => self.spawn(async move {
                    let what = format!("move {} {}(s)", req.names.len(), req.kind.as_str());
                    let result = c.move_objects(&req).await;
                    Msg::Mutated {
                        what,
                        result,
                        refresh: Refresh::Org,
                    }
                }),
            }
        }
    }
}
