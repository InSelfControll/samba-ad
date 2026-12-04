//! HTML pages for the Organization (OU tree, moves, GPO links) and Teams.

use askama::Template;
use axum::extract::{Path, Query, State};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum::Router;
use serde::Deserialize;

use adctl_core::dn::{self, TreeNode};
use adctl_core::*;

use crate::auth::{Admin, Auth, CsrfForm};
use crate::errors::{AppError, HtmlResult};
use crate::state::SharedState;
use crate::web::{enc, flash_redirect, ok_msg, page, render, Flash, Page};
use crate::{ad, org, teams};

/// Query-string spelling of the domain root.
pub const ROOT: &str = "@root";

pub fn routes() -> Router<SharedState> {
    Router::new()
        .route("/organization", get(organization_page))
        .route("/organization/ous", post(create_ou))
        .route("/organization/ou/update", post(update_ou))
        .route("/organization/ou/delete", post(delete_ou))
        .route("/organization/ou/delegate", post(delegate_ou))
        .route("/organization/move", post(move_objects))
        .route("/organization/gpo/link", post(gpo_link))
        .route("/organization/gpo/unlink", post(gpo_unlink))
        .route("/teams", get(teams_page).post(create_team))
        .route("/teams/new", get(team_new))
        .route("/teams/{slug}", get(team_page))
        .route("/teams/{slug}/remove", post(remove_team))
}

// ----------------------------------------------------------------- pickers --

pub struct OuOption {
    pub rel: String,
    pub label: String,
    pub selected: bool,
}

/// A `<select>` of containers plus the optional "create a new OU inside it"
/// field (see `partials/ou_picker.html`).
pub struct OuPicker {
    pub options: Vec<OuOption>,
    pub allow_new: bool,
    /// Label of a first, empty-valued option meaning "do not set anything"
    /// (the inventory default applies).
    pub inherit: Option<String>,
}

impl OuPicker {
    pub fn with_inherit(mut self, label: String) -> Self {
        for o in &mut self.options {
            o.selected = false;
        }
        self.options
            .retain(|o| !o.label.ends_with("(created on first use)"));
        self.inherit = Some(label);
        self
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Pick {
    /// OUs plus `CN=Users` / `CN=Computers`: where objects may live.
    Objects,
    /// Organizational units only (computer accounts that need a delegation).
    OusOnly,
    /// OUs and the domain root: where an OU may be created or moved to.
    Parents,
}

/// `Computers / Linux` for `OU=Linux,OU=Computers`.
pub fn path_label(rel: &str) -> String {
    match dn::parse_rel_dn(rel) {
        Ok(rdns) if !rdns.is_empty() => rdns
            .iter()
            .rev()
            .map(|r| r.value.as_str())
            .collect::<Vec<_>>()
            .join(" / "),
        _ => "(domain root)".to_string(),
    }
}

pub fn picker(org: &Organization, selected: &str, pick: Pick, allow_new: bool) -> OuPicker {
    let mut options: Vec<OuOption> = Vec::new();
    if pick == Pick::Parents {
        options.push(OuOption {
            rel: ROOT.into(),
            label: format!("{} (domain root)", org.domain),
            selected: selected.is_empty() || selected == ROOT,
        });
    }
    let mut rows: Vec<&OrgUnit> = org
        .ous
        .iter()
        .filter(|o| match pick {
            Pick::Objects => o.usable,
            Pick::OusOnly | Pick::Parents => o.usable && o.kind == ContainerKind::Ou,
        })
        .collect();
    rows.sort_by_key(|o| path_label(&o.rel).to_lowercase());
    let mut any = options.iter().any(|o| o.selected);
    for o in rows {
        let sel = dn::same_rel_dn(&o.rel, selected);
        any |= sel;
        options.push(OuOption {
            rel: o.rel.clone(),
            label: if o.kind == ContainerKind::Container {
                format!("{} (built-in container)", o.name)
            } else {
                path_label(&o.rel)
            },
            selected: sel,
        });
    }
    // a default that does not exist yet (e.g. OU=Windows,OU=Computers before
    // the first machine): offer it, it is created on use
    if !any && !selected.is_empty() && selected != ROOT && dn::normalize_rel_dn(selected).is_ok() {
        options.insert(
            0,
            OuOption {
                rel: selected.to_string(),
                label: format!("{} (created on first use)", path_label(selected)),
                selected: true,
            },
        );
    }
    OuPicker {
        options,
        allow_new,
        inherit: None,
    }
}

fn from_root(s: &str) -> String {
    if s.trim() == ROOT {
        String::new()
    } else {
        s.trim().to_string()
    }
}

struct Fields(Vec<(String, String)>);

impl Fields {
    fn get(&self, k: &str) -> String {
        self.0
            .iter()
            .find(|(key, _)| key == k)
            .map(|(_, v)| v.trim().to_string())
            .unwrap_or_default()
    }
    fn opt(&self, k: &str) -> Option<String> {
        Some(self.get(k)).filter(|s| !s.is_empty())
    }
    fn all(&self, k: &str) -> Vec<String> {
        self.0
            .iter()
            .filter(|(key, v)| key == k && !v.trim().is_empty())
            .map(|(_, v)| v.trim().to_string())
            .collect()
    }
    fn flag(&self, k: &str) -> bool {
        self.0.iter().any(|(key, _)| key == k)
    }
}

// ------------------------------------------------------------ organization --

fn esc(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

fn plural(n: u32, one: &str, many: &str) -> Option<String> {
    match n {
        0 => None,
        1 => Some(format!("1 {one}")),
        n => Some(format!("{n} {many}")),
    }
}

pub fn counts_label(c: &ObjectCounts) -> String {
    let parts: Vec<String> = [
        plural(c.users, "user", "users"),
        plural(c.groups, "group", "groups"),
        plural(c.computers, "computer", "computers"),
        plural(c.other, "other", "other"),
    ]
    .into_iter()
    .flatten()
    .collect();
    if parts.is_empty() {
        "empty".into()
    } else {
        parts.join(" · ")
    }
}

/// The tree as nested `<details>` (collapsible without JavaScript). Built
/// here because askama has no recursion; every dynamic value is escaped.
fn tree_html(nodes: &[TreeNode<OrgUnit>], selected: &str, out: &mut String) {
    out.push_str("<ul class=\"tree\">");
    for n in nodes {
        let o = &n.item;
        let current = dn::same_rel_dn(&o.rel, selected);
        let mut row = String::new();
        row.push_str(&format!(
            "<a class=\"tree-link\" href=\"/organization?ou={}#ou\"{}><svg class=\"icon\" aria-hidden=\"true\"><use href=\"#i-{}\"></use></svg><span class=\"tree-name\">{}</span></a>",
            esc(&enc(&o.rel)),
            if current { " aria-current=\"true\"" } else { "" },
            if o.kind == ContainerKind::Ou { "folder" } else { "lock" },
            esc(&o.name),
        ));
        row.push_str("<span class=\"tree-meta\">");
        if o.team.is_some() {
            row.push_str("<span class=\"badge badge-plain badge-info\">team</span>");
        }
        if o.system {
            row.push_str("<span class=\"badge badge-plain\">system</span>");
        } else if o.protected {
            row.push_str("<span class=\"badge badge-plain badge-warn\">protected</span>");
        }
        if !o.gp_links.is_empty() {
            row.push_str(&format!(
                "<span class=\"badge badge-plain\">{} GPO</span>",
                o.gp_links.len()
            ));
        }
        row.push_str(&format!(
            "<span class=\"tree-counts\">{}</span></span>",
            esc(&counts_label(&o.counts))
        ));
        out.push_str("<li>");
        if n.children.is_empty() {
            out.push_str(&format!("<div class=\"tree-row tree-leaf\">{row}</div>"));
        } else {
            out.push_str(&format!(
                "<details open><summary class=\"tree-row\"><svg class=\"icon chev\" aria-hidden=\"true\"><use href=\"#i-chevron\"></use></svg>{row}</summary>"
            ));
            tree_html(&n.children, selected, out);
            out.push_str("</details>");
        }
        out.push_str("</li>");
    }
    out.push_str("</ul>");
}

pub struct ObjRow {
    pub name: String,
    pub kind: &'static str,
    pub kind_class: &'static str,
    pub description: String,
    pub system: bool,
    pub href: String,
}

fn obj_row(o: &OrgObject) -> ObjRow {
    let (kind_class, href) = match o.kind {
        ObjectKind::User => ("badge-info", format!("/users#user-{}", o.name)),
        ObjectKind::Group => ("badge-neutral", "/groups".to_string()),
        ObjectKind::Computer => ("badge-ok", "/servers".to_string()),
    };
    ObjRow {
        name: o.name.clone(),
        kind: o.kind.as_str(),
        kind_class,
        description: o.description.clone(),
        system: o.system,
        href,
    }
}

#[derive(Deserialize, Default)]
struct OrgQuery {
    #[serde(default)]
    ou: Option<String>,
    #[serde(default)]
    ok: Option<String>,
    #[serde(default)]
    err: Option<String>,
}

#[derive(Template)]
#[template(path = "organization.html")]
struct OrganizationTpl {
    page: Page,
    domain: String,
    total_ous: usize,
    tree: String,
    /// Selected container; `None` when nothing (or the root) is selected.
    sel: Option<OrgUnit>,
    sel_root: bool,
    show_gpo: bool,
    sel_param: String,
    sel_path: String,
    sel_counts: String,
    sel_empty: bool,
    objects: Vec<ObjRow>,
    links: Vec<GpoLinkView>,
    gpos: Vec<GpoInfo>,
    parent_picker: OuPicker,
    move_ou_picker: OuPicker,
    move_picker: OuPicker,
    defaults: OuDefaults,
    linux_delegated: bool,
    windows_delegated: bool,
}

async fn organization_page(
    State(state): State<SharedState>,
    Auth(user): Auth,
    Query(q): Query<OrgQuery>,
) -> HtmlResult<Html<String>> {
    let org = org::load(&state).await?;
    let param = q.ou.unwrap_or_default();
    let sel_root = param == ROOT;
    let sel = if sel_root || param.is_empty() {
        None
    } else {
        let rel = validate::container_path(&param)?;
        Some(
            org.ou(&rel)
                .cloned()
                .ok_or_else(|| AppError::NotFound(format!("no container {rel}")))?,
        )
    };
    let sel_rel = sel.as_ref().map(|o| o.rel.clone()).unwrap_or_default();
    let items: Vec<(String, OrgUnit)> =
        org.ous.iter().map(|o| (o.rel.clone(), o.clone())).collect();
    let mut tree = String::new();
    tree_html(&dn::build_tree(&items), &sel_rel, &mut tree);
    let objects = org
        .objects
        .iter()
        .filter(|o| sel.is_some() && dn::same_rel_dn(&o.ou, &sel_rel))
        .map(obj_row)
        .collect();
    let links = match &sel {
        Some(o) => o.gp_links.clone(),
        None => org.domain_links.clone(),
    };
    let new_parent = match &sel {
        Some(o) if o.kind == ContainerKind::Ou && o.usable => o.rel.clone(),
        _ => String::new(),
    };
    let sel_parent = dn::parent_rel_dn(&sel_rel).unwrap_or_default();
    let d = org.defaults.clone();
    render(OrganizationTpl {
        page: page(
            &user,
            "organization",
            Flash {
                ok: q.ok,
                err: q.err,
                ..Default::default()
            },
        ),
        domain: org.domain.clone(),
        total_ous: org
            .ous
            .iter()
            .filter(|o| o.kind == ContainerKind::Ou)
            .count(),
        tree,
        show_gpo: sel_root || sel.as_ref().is_some_and(|o| o.kind == ContainerKind::Ou),
        sel_param: if sel_root {
            ROOT.into()
        } else {
            sel_rel.clone()
        },
        sel_path: path_label(&sel_rel),
        sel_counts: sel
            .as_ref()
            .map(|o| counts_label(&o.counts))
            .unwrap_or_default(),
        sel_empty: sel.as_ref().is_some_and(|o| o.counts.total() == 0),
        linux_delegated: sel
            .as_ref()
            .is_some_and(|o| o.join_delegations.contains(&d.linux_join_account)),
        windows_delegated: sel
            .as_ref()
            .is_some_and(|o| o.join_delegations.contains(&d.windows_join_account)),
        parent_picker: picker(&org, &new_parent, Pick::Parents, false),
        move_ou_picker: picker(&org, &sel_parent, Pick::Parents, false),
        move_picker: picker(&org, &d.users, Pick::Objects, true),
        objects,
        links,
        gpos: org.gpos,
        defaults: d,
        sel,
        sel_root,
    })
}

fn back(rel: &str) -> String {
    if rel.is_empty() {
        "/organization".to_string()
    } else {
        format!("/organization?ou={}", enc(rel))
    }
}

/// Redirect to the organization page of `rel` with a flash (the path already
/// carries a query string, so the flash is appended with `&`).
fn org_redirect(rel: &str, res: Result<String, AppError>) -> Response {
    let base = if rel.is_empty() {
        "/organization?".to_string()
    } else {
        format!("/organization?ou={}&", enc(rel))
    };
    let url = match res {
        Ok(m) => format!("{base}ok={}", enc(&m)),
        Err(e) => format!("{base}err={}", enc(&e.to_string())),
    };
    Redirect::to(&url).into_response()
}

async fn create_ou(
    State(state): State<SharedState>,
    Admin(user): Admin,
    CsrfForm(pairs): CsrfForm<Vec<(String, String)>>,
) -> Response {
    let f = Fields(pairs);
    let req = CreateOuRequest {
        name: f.get("name"),
        parent: from_root(&f.get("parent")),
        description: f.get("description"),
        delegate_linux_join: f.flag("delegate_linux_join"),
        delegate_windows_join: f.flag("delegate_windows_join"),
    };
    match org::create_ou(&state, &user, &req).await {
        Ok((rel, o)) => org_redirect(&rel, ok_msg(Ok(o))),
        Err(e) => org_redirect(&req.parent, Err(e)),
    }
}

async fn update_ou(
    State(state): State<SharedState>,
    Admin(user): Admin,
    CsrfForm(pairs): CsrfForm<Vec<(String, String)>>,
) -> Response {
    let f = Fields(pairs);
    let rel = f.get("ou");
    let req = UpdateOuRequest {
        name: f.opt("name"),
        parent: f
            .0
            .iter()
            .any(|(k, _)| k == "parent")
            .then(|| from_root(&f.get("parent"))),
        description: f
            .0
            .iter()
            .any(|(k, _)| k == "description")
            .then(|| f.get("description")),
    };
    match org::update_ou(&state, &user, &rel, &req).await {
        Ok((new, o)) => org_redirect(&new, ok_msg(Ok(o))),
        Err(e) => org_redirect(&rel, Err(e)),
    }
}

async fn delete_ou(
    State(state): State<SharedState>,
    Admin(user): Admin,
    CsrfForm(pairs): CsrfForm<Vec<(String, String)>>,
) -> Response {
    let rel = Fields(pairs).get("ou");
    match org::delete_ou(&state, &user, &rel).await {
        Ok(o) => org_redirect(&dn::parent_rel_dn(&rel).unwrap_or_default(), ok_msg(Ok(o))),
        Err(e) => org_redirect(&rel, Err(e)),
    }
}

async fn delegate_ou(
    State(state): State<SharedState>,
    Admin(user): Admin,
    CsrfForm(pairs): CsrfForm<Vec<(String, String)>>,
) -> Response {
    let f = Fields(pairs);
    let rel = f.get("ou");
    org_redirect(
        &rel,
        ok_msg(org::delegate(&state, &user, &rel, &f.get("purpose")).await),
    )
}

/// Bulk move. `names` repeats; each value is `kind:name` (the organization
/// page mixes kinds) or a bare name with a separate `kind` field.
async fn move_objects(
    State(state): State<SharedState>,
    Admin(user): Admin,
    CsrfForm(pairs): CsrfForm<Vec<(String, String)>>,
) -> Response {
    let f = Fields(pairs);
    let back_to = f.get("back");
    let back_to = if back_to.starts_with('/') && !back_to.starts_with("//") {
        back_to
    } else {
        back(&f.get("ou"))
    };
    let default_kind = f.get("kind");
    let mut by_kind: Vec<(ObjectKind, Vec<String>)> = Vec::new();
    let res = async {
        for v in f.all("names") {
            let (k, n) = match v.split_once(':') {
                Some((k, n)) => (k.to_string(), n.to_string()),
                None => (default_kind.clone(), v.clone()),
            };
            let kind = match k.as_str() {
                "user" => ObjectKind::User,
                "group" => ObjectKind::Group,
                "computer" => ObjectKind::Computer,
                _ => return Err(AppError::BadRequest("unknown object kind".into())),
            };
            match by_kind.iter_mut().find(|(x, _)| *x == kind) {
                Some((_, v)) => v.push(n),
                None => by_kind.push((kind, vec![n])),
            }
        }
        if by_kind.is_empty() {
            return Err(AppError::BadRequest(
                "select at least one object to move".into(),
            ));
        }
        let mut target = from_root(&f.get("target"));
        let mut new_ou = f.opt("new_ou");
        let mut messages = Vec::new();
        for (kind, names) in by_kind {
            let o = org::move_objects(
                &state,
                &user,
                &MoveObjectsRequest {
                    kind,
                    names,
                    target: target.clone(),
                    new_ou: new_ou.take(),
                },
            )
            .await?;
            // the new OU exists after the first call: later kinds go there too
            if let Some(created) = o
                .messages
                .iter()
                .find_map(|m| m.strip_prefix("OU created: "))
            {
                target = created.to_string();
            }
            messages.extend(o.messages);
        }
        Ok(messages.join("; "))
    }
    .await;
    let sep = if back_to.contains('?') { '&' } else { '?' };
    let url = match res {
        Ok(m) => format!("{back_to}{sep}ok={}", enc(&m)),
        Err(e) => format!("{back_to}{sep}err={}", enc(&e.to_string())),
    };
    Redirect::to(&url).into_response()
}

async fn gpo_link(
    State(state): State<SharedState>,
    Admin(user): Admin,
    CsrfForm(pairs): CsrfForm<Vec<(String, String)>>,
) -> Response {
    let f = Fields(pairs);
    let param = f.get("ou");
    let rel = from_root(&param);
    let req = GpoLinkRequest {
        gpo: f.get("gpo"),
        enforced: f.flag("enforced"),
        disabled: f.flag("disabled"),
    };
    let res = org::link_gpo(&state, &user, &rel, &req).await.map(|o| {
        if o.changed {
            format!(
                "GPO link saved ({}{})",
                if req.enforced {
                    "enforced"
                } else {
                    "not enforced"
                },
                if req.disabled { ", link disabled" } else { "" }
            )
        } else {
            "GPO link unchanged".to_string()
        }
    });
    org_redirect(&param, res)
}

async fn gpo_unlink(
    State(state): State<SharedState>,
    Admin(user): Admin,
    CsrfForm(pairs): CsrfForm<Vec<(String, String)>>,
) -> Response {
    let f = Fields(pairs);
    let param = f.get("ou");
    let res = org::unlink_gpo(&state, &user, &from_root(&param), &f.get("gpo"))
        .await
        .map(|_| "GPO unlinked".to_string());
    org_redirect(&param, res)
}

// -------------------------------------------------------------------- teams --

pub struct TeamRow {
    pub slug: String,
    pub name: String,
    pub ou: String,
    pub description: String,
    pub members: usize,
    pub group: String,
    pub gid: u64,
    pub group_missing: bool,
    pub mail: String,
    pub manager: String,
}

fn team_row(t: &Team) -> TeamRow {
    TeamRow {
        slug: t.slug.clone(),
        name: t.name.clone(),
        ou: t.ou.clone(),
        description: t.description.clone(),
        members: t.group.as_ref().map(|g| g.members.len()).unwrap_or(0),
        group: teams::group_name(&t.slug),
        gid: t.group.as_ref().map(|g| g.gid).unwrap_or(0),
        group_missing: t.group.is_none(),
        mail: t.list.as_ref().map(|l| l.mail.clone()).unwrap_or_default(),
        manager: t.manager.clone(),
    }
}

#[derive(Template)]
#[template(path = "teams.html")]
struct TeamsTpl {
    page: Page,
    teams: Vec<TeamRow>,
    default_parent: String,
}

async fn teams_page(
    State(state): State<SharedState>,
    Auth(user): Auth,
    Query(f): Query<Flash>,
) -> HtmlResult<Html<String>> {
    let v = teams::view(&state).await?;
    render(TeamsTpl {
        page: page(&user, "teams", f),
        teams: v.teams.iter().map(team_row).collect(),
        default_parent: v.default_parent,
    })
}

#[derive(Template)]
#[template(path = "team_new.html")]
struct TeamNewTpl {
    page: Page,
    parent_picker: OuPicker,
    users: Vec<User>,
    mail_domain: String,
    default_parent: String,
}

async fn team_new(
    State(state): State<SharedState>,
    Admin(user): Admin,
    Query(f): Query<Flash>,
) -> HtmlResult<Html<String>> {
    let (org, dir) = futures::join!(org::load(&state), ad::list(&state));
    let (org, dir) = (org?, dir?);
    render(TeamNewTpl {
        page: page(&user, "teams", f),
        parent_picker: picker(&org, &state.config.teams_ou, Pick::OusOnly, false),
        users: dir.users,
        mail_domain: state.config.mail_domain().to_string(),
        default_parent: state.config.teams_ou.clone(),
    })
}

async fn create_team(
    State(state): State<SharedState>,
    Admin(user): Admin,
    CsrfForm(pairs): CsrfForm<Vec<(String, String)>>,
) -> Response {
    let f = Fields(pairs);
    let mut members = f.all("members");
    members.extend(crate::ops::parse_list(&f.get("more_members")));
    let req = CreateTeamRequest {
        name: f.get("name"),
        slug: f.opt("slug"),
        parent: f.opt("parent"),
        description: f.get("description"),
        create_list: f.flag("create_list"),
        manager: f.opt("manager"),
        members,
    };
    match teams::create(&state, &user, &req).await {
        Ok((t, done)) => Redirect::to(&format!(
            "/teams/{}?ok={}",
            t.slug,
            enc(&format!("team {} created: {}", t.name, done.join("; ")))
        ))
        .into_response(),
        Err(e) => flash_redirect("/teams/new", Err(e)),
    }
}

#[derive(Template)]
#[template(path = "team.html")]
struct TeamTpl {
    page: Page,
    t: Team,
    row: TeamRow,
    others: Vec<ObjRow>,
    access: Option<GroupPermissions>,
    move_picker: OuPicker,
}

async fn team_page(
    State(state): State<SharedState>,
    Auth(user): Auth,
    Path(slug): Path<String>,
    Query(f): Query<Flash>,
) -> HtmlResult<Html<String>> {
    if !validate::is_slug(&slug) {
        return Err(AppError::NotFound("no such team".into()));
    }
    let (org, dir) = futures::join!(org::load(&state), ad::list(&state));
    let (org, dir) = (org?, dir?);
    let t = teams::assemble(&org, &dir)
        .into_iter()
        .find(|t| t.slug == slug)
        .ok_or_else(|| AppError::NotFound(format!("no team {slug}")))?;
    let group = teams::group_name(&slug);
    let list = teams::list_name(&slug);
    let report = crate::files::permissions_report(&state, &dir)?;
    let access = report.groups.into_iter().find(|g| g.name == group);
    let others = t
        .contents
        .iter()
        .filter(|o| !(o.kind == ObjectKind::Group && (o.name == group || o.name == list)))
        .map(obj_row)
        .collect();
    render(TeamTpl {
        page: page(&user, "teams", f),
        row: team_row(&t),
        others,
        access,
        move_picker: picker(&org, &state.config.users_ou, Pick::Objects, false),
        t,
    })
}

async fn remove_team(
    State(state): State<SharedState>,
    Admin(user): Admin,
    Path(slug): Path<String>,
    CsrfForm(pairs): CsrfForm<Vec<(String, String)>>,
) -> Response {
    let f = Fields(pairs);
    let req = RemoveTeamRequest {
        remove_members: f.flag("remove_members"),
        move_contents_to: f
            .opt("move_contents_to")
            .filter(|_| f.flag("move_contents")),
    };
    match teams::remove(&state, &user, &slug, &req).await {
        Ok(o) => flash_redirect(
            "/teams",
            Ok(format!("team {slug} removed: {}", o.messages.join("; "))),
        ),
        Err(e) => flash_redirect(&format!("/teams/{slug}"), Err(e)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ou(rel: &str, kind: ContainerKind, usable: bool) -> OrgUnit {
        OrgUnit {
            rel: rel.into(),
            name: dn::leaf_name(rel).unwrap(),
            kind,
            description: String::new(),
            system: kind == ContainerKind::Container,
            protected: false,
            counts: ObjectCounts::default(),
            gp_links: vec![],
            block_inheritance: false,
            join_delegations: vec![],
            team: None,
            managed_by: String::new(),
            usable,
        }
    }

    fn org() -> Organization {
        Organization {
            base_dn: "DC=x".into(),
            domain: "x.test".into(),
            ous: vec![
                ou("CN=Users", ContainerKind::Container, true),
                ou("CN=Builtin", ContainerKind::Container, false),
                ou("OU=Computers", ContainerKind::Ou, true),
                ou("OU=Linux,OU=Computers", ContainerKind::Ou, true),
                ou("OU=Domain Controllers", ContainerKind::Ou, false),
                ou("OU=<b>&\"x", ContainerKind::Ou, true),
            ],
            objects: vec![],
            gpos: vec![],
            domain_links: vec![],
            defaults: OuDefaults::default(),
        }
    }

    #[test]
    fn pickers_offer_the_right_containers() {
        let o = org();
        let p = picker(&o, "CN=Users", Pick::Objects, true);
        let rels: Vec<&str> = p.options.iter().map(|x| x.rel.as_str()).collect();
        assert!(rels.contains(&"CN=Users") && rels.contains(&"OU=Linux,OU=Computers"));
        assert!(!rels.contains(&"CN=Builtin") && !rels.contains(&"OU=Domain Controllers"));
        assert_eq!(p.options.iter().filter(|x| x.selected).count(), 1);
        let p = picker(&o, "ou=linux,ou=computers", Pick::OusOnly, true);
        assert!(!p.options.iter().any(|x| x.rel == "CN=Users"));
        let sel = p.options.iter().find(|x| x.selected).unwrap();
        assert_eq!(sel.label, "Computers / Linux");
        let p = picker(&o, "", Pick::Parents, false);
        assert_eq!(p.options[0].rel, ROOT);
        assert!(p.options[0].selected);
        // a default OU that does not exist yet is still offered
        let p = picker(&o, "OU=Windows,OU=Computers", Pick::OusOnly, true);
        assert!(p.options[0].selected && p.options[0].label.contains("created on first use"));
    }

    #[test]
    fn tree_markup_is_escaped_and_nested() {
        let o = org();
        let items: Vec<(String, OrgUnit)> =
            o.ous.iter().map(|x| (x.rel.clone(), x.clone())).collect();
        let mut html = String::new();
        tree_html(&dn::build_tree(&items), "OU=Linux,OU=Computers", &mut html);
        assert!(html.contains("&lt;b&gt;&amp;&quot;x"));
        assert!(!html.contains("<b>&"));
        assert!(html.contains("<details open><summary"));
        assert_eq!(html.matches("aria-current=\"true\"").count(), 1);
        assert_eq!(html.matches("<ul class=\"tree\">").count(), 2);
        assert_eq!(counts_label(&ObjectCounts::default()), "empty");
        assert_eq!(
            counts_label(&ObjectCounts {
                users: 1,
                groups: 2,
                computers: 0,
                ous: 3,
                other: 0
            }),
            "1 user · 2 groups"
        );
    }
}
