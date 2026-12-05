//! Organization: OU tree, object moves, GPO links, distribution lists and
//! the Linux computer-OU settings in the inventory. AD work goes through
//! `adorg.py` inside the primary DC (SamDB/ldb, environment arguments only);
//! every DN is validated and RFC 4514-escaped by `adctl_core::dn` first.

use std::collections::BTreeSet;

use serde::Deserialize;

use adctl_core::dn;
use adctl_core::gplink::{self, GpLink};
use adctl_core::inventory::COMPUTER_OU_VAR;
use adctl_core::permissions;
use adctl_core::validate;
use adctl_core::{
    ConvertGroupRequest, CreateGroupRequest, CreateOuRequest, GpoInfo, GpoLinkRequest, GpoLinkView,
    GroupKind, GroupScope, MoveObjectsRequest, ObjectCounts, ObjectKind, Ok as OkOut, OrgObject,
    OrgUnit, Organization, OuDefaults, UpdateOuRequest,
};

use crate::auth::CurrentUser;
use crate::cmd;
use crate::errors::AppError;
use crate::state::SharedState;

const SCRIPT: &str = include_str!("adorg.py");

#[derive(Deserialize)]
struct RawOu {
    rel: String,
    name: String,
    kind: adctl_core::ContainerKind,
    #[serde(default)]
    description: String,
    system: bool,
    protected: bool,
    counts: ObjectCounts,
    #[serde(default)]
    gplink: String,
    #[serde(default)]
    block_inheritance: bool,
    #[serde(default)]
    join_delegations: Vec<String>,
    #[serde(default)]
    team: Option<String>,
    #[serde(default)]
    managed_by: String,
    usable: bool,
}

#[derive(Deserialize)]
struct RawList {
    base_dn: String,
    domain: String,
    ous: Vec<RawOu>,
    objects: Vec<OrgObject>,
    gpos: Vec<GpoInfo>,
    #[serde(default)]
    domain_gplink: String,
}

#[derive(Deserialize, Default)]
struct Mutation {
    #[serde(default)]
    changed: bool,
    #[serde(default)]
    rel: String,
    #[serde(default)]
    messages: Vec<String>,
}

impl Mutation {
    fn ok(self) -> OkOut {
        OkOut {
            ok: true,
            messages: self.messages,
            changed: self.changed,
        }
    }
}

/// Map a one-line `adorg.py` error to an HTTP status.
fn classify(msg: String) -> AppError {
    let m = msg.to_ascii_lowercase();
    if m.contains("traceback") {
        AppError::Internal(format!("directory operation failed: {msg}"))
    } else if m.contains("already exists")
        || m.contains("already used")
        || m.contains("is already a")
        || m.contains("not empty")
        || m.contains("protected from")
        || m.contains("system ")
        || m.contains("built-in")
        || m.contains("still has")
        || m.contains("primary group")
        || m.contains("into itself")
    {
        AppError::Conflict(msg)
    } else if m.contains("not found") || m.contains("no such") {
        AppError::NotFound(msg)
    } else {
        AppError::BadRequest(msg)
    }
}

async fn adorg(state: &SharedState, env: &[(&str, &str)]) -> Result<String, AppError> {
    let mut argv = vec!["podman".to_string(), "exec".to_string(), "-i".to_string()];
    for (k, v) in env {
        if v.contains('\0') {
            return Err(AppError::BadRequest("NUL byte in argument".into()));
        }
        argv.push("-e".into());
        argv.push(format!("{k}={v}"));
    }
    argv.push(state.config.primary_dc().to_string());
    argv.extend(["python3".to_string(), "-c".to_string(), SCRIPT.to_string()]);
    let out = cmd::run(&argv, Some(b""), state.cmd_timeout()).await?;
    if !out.success() {
        return Err(classify(out.message()));
    }
    Ok(out.stdout)
}

async fn mutate(state: &SharedState, env: &[(&str, &str)]) -> Result<Mutation, AppError> {
    let raw = adorg(state, env).await?;
    serde_json::from_str(raw.trim())
        .map_err(|e| AppError::Internal(format!("adorg answer: {e}: {}", raw.trim())))
}

fn audit<T>(
    state: &SharedState,
    user: &CurrentUser,
    action: &str,
    target: &str,
    res: &Result<T, AppError>,
    detail: impl Fn(&T) -> String,
) {
    match res {
        Ok(v) => state
            .audit
            .record(&user.username, &user.ip, action, target, "ok", &detail(v)),
        Err(e) => state.audit.record(
            &user.username,
            &user.ip,
            action,
            target,
            "error",
            &e.to_string(),
        ),
    }
}

fn msgs(o: &OkOut) -> String {
    o.messages.join("; ")
}

fn link_views(raw: &str, gpos: &[GpoInfo]) -> Vec<GpoLinkView> {
    gplink::parse(raw)
        .unwrap_or_default()
        .into_iter()
        .map(|l| {
            let gpo = gpos.iter().find(|g| g.dn.eq_ignore_ascii_case(&l.dn));
            GpoLinkView {
                gpo: gpo
                    .map(|g| g.guid.clone())
                    .or_else(|| l.guid())
                    .unwrap_or_else(|| l.dn.clone()),
                name: gpo
                    .map(|g| g.name.clone())
                    .or_else(|| l.guid())
                    .unwrap_or_else(|| l.dn.clone()),
                enforced: l.enforced,
                disabled: l.disabled,
                missing: gpo.is_none(),
            }
        })
        .collect()
}

pub fn defaults(state: &SharedState) -> OuDefaults {
    let c = &state.config;
    OuDefaults {
        users: c.users_ou.clone(),
        groups: c.groups_ou.clone(),
        linux: c.linux_ou.clone(),
        windows: c.windows_ou.clone(),
        teams: c.teams_ou.clone(),
        mail_domain: c.mail_domain().to_string(),
        linux_join_account: c.linux_join_account.clone(),
        windows_join_account: c.windows_join_account.clone(),
    }
}

/// The whole organisation: containers with counts, their objects, GPOs.
pub async fn load(state: &SharedState) -> Result<Organization, AppError> {
    let raw = adorg(state, &[("ADORG_CMD", "list")]).await?;
    let list: RawList = serde_json::from_str(raw.trim())
        .map_err(|e| AppError::Internal(format!("organization listing: {e}")))?;
    let ous = list
        .ous
        .into_iter()
        .map(|o| OrgUnit {
            gp_links: link_views(&o.gplink, &list.gpos),
            rel: o.rel,
            name: o.name,
            kind: o.kind,
            description: o.description,
            system: o.system,
            protected: o.protected,
            counts: o.counts,
            block_inheritance: o.block_inheritance,
            join_delegations: o.join_delegations,
            team: o.team,
            managed_by: o.managed_by,
            usable: o.usable,
        })
        .collect();
    Ok(Organization {
        domain_links: link_views(&list.domain_gplink, &list.gpos),
        base_dn: list.base_dn,
        domain: list.domain,
        ous,
        objects: list.objects,
        gpos: list.gpos,
        defaults: defaults(state),
    })
}

// --------------------------------------------------------------------- OUs --

/// Which join accounts get the create-computer delegation on a new OU.
fn delegate_accounts(state: &SharedState, linux: bool, windows: bool) -> String {
    let mut v = Vec::new();
    if linux {
        v.push(state.config.linux_join_account.as_str());
    }
    if windows {
        v.push(state.config.windows_join_account.as_str());
    }
    v.join(",")
}

pub async fn create_ou(
    state: &SharedState,
    user: &CurrentUser,
    req: &CreateOuRequest,
) -> Result<(String, OkOut), AppError> {
    let res = async {
        let name = req.name.trim();
        validate::ou_name(name)?;
        validate::short_text(&req.description, "description")?;
        let parent = validate::container_path(&req.parent)?;
        let rel = dn::child_rel_dn("OU", name, &parent)?;
        let delegate = delegate_accounts(state, req.delegate_linux_join, req.delegate_windows_join);
        let m = mutate(
            state,
            &[
                ("ADORG_CMD", "ou_create"),
                ("ADORG_DN", &rel),
                ("ADORG_DESCRIPTION", req.description.trim()),
                ("ADORG_DELEGATE", &delegate),
            ],
        )
        .await?;
        Ok((m.rel.clone(), m.ok()))
    }
    .await;
    audit(state, user, "ou.create", &req.name, &res, |(rel, o)| {
        format!("{rel}; {}", msgs(o))
    });
    res
}

/// Rename, re-parent and/or describe an OU.
pub async fn update_ou(
    state: &SharedState,
    user: &CurrentUser,
    rel: &str,
    req: &UpdateOuRequest,
) -> Result<(String, OkOut), AppError> {
    let mut res = async {
        let rel = validate::container_path_not_root(rel)?;
        let mut current = rel.clone();
        let mut messages = Vec::new();
        let mut changed = false;
        // login groups inside this OU get a new DN with the OU: remembered
        // before the move, re-applied to their hosts afterwards
        let mut login_groups_inside: Vec<String> = Vec::new();
        if req.name.is_some() || req.parent.is_some() {
            let name = match req.name.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                Some(n) => {
                    validate::ou_name(n)?;
                    n.to_string()
                }
                None => dn::leaf_name(&rel)?,
            };
            let parent = match &req.parent {
                Some(p) => validate::container_path(p)?,
                None => dn::parent_rel_dn(&rel)?,
            };
            let new = dn::child_rel_dn("OU", &name, &parent)?;
            if new != rel {
                if dn::is_within(&parent, &rel) {
                    return Err(AppError::Conflict(
                        "an OU cannot be moved into itself".into(),
                    ));
                }
                if let (Ok(org), Ok(doc)) = (load(state).await, crate::files::load_policy(state)) {
                    login_groups_inside =
                        permissions::login_groups_in_ou(&doc.policy, &org.objects, &rel);
                }
                let m = mutate(
                    state,
                    &[
                        ("ADORG_CMD", "ou_move"),
                        ("ADORG_DN", &rel),
                        ("ADORG_NEW", &new),
                    ],
                )
                .await?;
                changed |= m.changed;
                current = m.rel.clone();
                messages.extend(m.messages);
            }
        }
        if let Some(d) = &req.description {
            validate::short_text(d, "description")?;
            let m = mutate(
                state,
                &[
                    ("ADORG_CMD", "ou_describe"),
                    ("ADORG_DN", &current),
                    ("ADORG_DESCRIPTION", d.trim()),
                ],
            )
            .await?;
            if m.changed {
                changed = true;
                messages.push("description updated".into());
            }
        }
        Ok((
            current,
            OkOut {
                ok: true,
                messages,
                changed,
            },
            login_groups_inside,
        ))
    }
    .await;
    if let Ok((new, _, groups)) = &mut res {
        if !dn::same_rel_dn(new, rel) {
            let groups = std::mem::take(groups);
            let extra = reapply_for_moved_login_groups(state, user, &groups).await;
            if let Ok((_, o, _)) = &mut res {
                o.messages.extend(extra);
            }
        }
    }
    let res = res.map(|(new, o, _)| (new, o));
    audit(state, user, "ou.update", rel, &res, |(new, o)| {
        format!("{new}; {}", msgs(o))
    });
    if let Ok((new, _)) = &res {
        if !dn::same_rel_dn(new, rel) {
            follow_renamed_ou(state, user, rel, new).await;
        }
    }
    res
}

/// Login groups whose DN just changed (moved to another OU, or their OU was
/// renamed/moved): with `access_provider = ad` the hosts' `ad_access_filter`
/// names those DNs, so their members would be locked out until the policy is
/// re-applied. Start that apply now, limited to the affected hosts, and say
/// so. Returns messages for the caller's answer; never fails the move.
pub async fn reapply_for_moved_login_groups(
    state: &SharedState,
    user: &CurrentUser,
    groups: &[String],
) -> Vec<String> {
    let mut messages = Vec::new();
    if groups.is_empty() {
        return messages;
    }
    let (policy, inv) = match (
        crate::files::load_policy(state),
        crate::files::load_inventory(state),
    ) {
        (Ok(doc), Ok((_, inv))) => (doc.policy, inv),
        (Err(e), _) | (_, Err(e)) => {
            messages.push(format!(
                "WARNING: could not read the policy/inventory to re-apply ad_access_filter: {e}; run Apply on the Policy page before members of {} are locked out",
                groups.join(", ")
            ));
            return messages;
        }
    };
    let mut hosts: Vec<String> = Vec::new();
    let mut moved: Vec<String> = Vec::new();
    for g in groups {
        let h = permissions::login_group_hosts(&policy, &inv, g);
        if !h.is_empty() {
            moved.push(g.clone());
            for x in h {
                if !hosts.contains(&x) {
                    hosts.push(x);
                }
            }
        }
    }
    if moved.is_empty() {
        return messages;
    }
    let reason = format!("login group DN changed: {}", moved.join(", "));
    if crate::files::access_provider(state) != "ad" {
        messages.push(format!(
            "{}: hosts use access_provider = simple (group names), no re-apply needed",
            moved.join(", ")
        ));
        return messages;
    }
    match crate::ops::start_policy_apply_for_hosts(state, user, &hosts, &reason) {
        Ok(j) => messages.push(format!(
            "policy re-apply job {} started for {} ({}: its DN is in their ad_access_filter)",
            j.id,
            hosts.join(", "),
            moved.join(", ")
        )),
        Err(e) => {
            state.audit.record(
                &user.username,
                &user.ip,
                "policy.reapply_after_move",
                &moved.join(","),
                "error",
                &format!("{e}; hosts {}", hosts.join(",")),
            );
            messages.push(format!(
                "WARNING: {} moved but the policy could not be re-applied ({e}). Until Apply runs on the Policy page, members of {} cannot log in to {} (ad_access_filter holds the old DN)",
                moved.join(", "),
                moved.join(", "),
                hosts.join(", ")
            ));
        }
    }
    messages
}

/// An OU the inventory names in `ad_computer_ou` was renamed or moved:
/// rewrite those values so later joins land in the same OU.
async fn follow_renamed_ou(state: &SharedState, user: &CurrentUser, old: &str, new: &str) {
    let _g = state.files_lock.lock().await;
    let res = crate::files::rewrite_computer_ou(state, old, new);
    if matches!(res, Ok(n) if n > 0) {
        crate::files::commit_hosts(
            state,
            &format!(
                "inventory: ad_computer_ou follows OU rename {old} -> {new} (adctl, {})",
                user.username
            ),
        )
        .await;
    }
    match res {
        Ok(0) => {}
        Ok(n) => state.audit.record(
            &user.username,
            &user.ip,
            "inventory.computer_ou",
            new,
            "ok",
            &format!("{n} ad_computer_ou value(s) in hosts.yml updated from {old}"),
        ),
        Err(e) => state.audit.record(
            &user.username,
            &user.ip,
            "inventory.computer_ou",
            new,
            "error",
            &e.to_string(),
        ),
    }
}

pub async fn delete_ou(
    state: &SharedState,
    user: &CurrentUser,
    rel: &str,
) -> Result<OkOut, AppError> {
    let res = async {
        let rel = validate::container_path_not_root(rel)?;
        Ok(
            mutate(state, &[("ADORG_CMD", "ou_delete"), ("ADORG_DN", &rel)])
                .await?
                .ok(),
        )
    }
    .await;
    audit(state, user, "ou.delete", rel, &res, msgs);
    res
}

/// Apply the create-computer delegation for the Linux or Windows join account.
pub async fn delegate(
    state: &SharedState,
    user: &CurrentUser,
    rel: &str,
    purpose: &str,
) -> Result<OkOut, AppError> {
    let res = async {
        let rel = validate::container_path_not_root(rel)?;
        let account = match purpose {
            "linux" => &state.config.linux_join_account,
            "windows" => &state.config.windows_join_account,
            _ => {
                return Err(AppError::BadRequest(
                    "purpose must be linux or windows".into(),
                ))
            }
        };
        Ok(mutate(
            state,
            &[
                ("ADORG_CMD", "delegate"),
                ("ADORG_DN", &rel),
                ("ADORG_ACCOUNT", account),
            ],
        )
        .await?
        .ok())
    }
    .await;
    audit(state, user, "ou.delegate", rel, &res, msgs);
    res
}

/// What an OU picker submitted: an existing container and, optionally, the
/// name of a new OU to create inside it. Returns the container to use
/// (creating the new OU and applying `delegate` accounts) and what was done.
pub async fn resolve_target(
    state: &SharedState,
    user: &CurrentUser,
    ou: Option<&str>,
    new_ou: Option<&str>,
    default: &str,
    delegate: &str,
) -> Result<(String, Vec<String>), AppError> {
    let base = match ou.map(str::trim).filter(|s| !s.is_empty()) {
        Some(o) => validate::container_path(o)?,
        None => validate::container_path(default)?,
    };
    let new_name = new_ou.map(str::trim).filter(|s| !s.is_empty());
    let Some(name) = new_name else {
        if !delegate.is_empty() && !base.is_empty() && base.to_ascii_uppercase().starts_with("OU=")
        {
            // an existing OU chosen for computers: make sure the join account
            // may create accounts there (idempotent)
            let org = load(state).await?;
            if org.ou(&base).is_none() {
                return Err(AppError::NotFound(format!("OU {base} not found")));
            }
            let mut messages = Vec::new();
            for account in delegate.split(',') {
                let res = mutate(
                    state,
                    &[
                        ("ADORG_CMD", "delegate"),
                        ("ADORG_DN", &base),
                        ("ADORG_ACCOUNT", account),
                    ],
                )
                .await
                .map(Mutation::ok);
                if matches!(&res, Ok(o) if o.changed) || res.is_err() {
                    audit(state, user, "ou.delegate", &base, &res, msgs);
                }
                messages.extend(res?.messages);
            }
            return Ok((base, messages));
        }
        return Ok((base, Vec::new()));
    };
    validate::ou_name(name)?;
    let rel = dn::child_rel_dn("OU", name, &base)?;
    let res = mutate(
        state,
        &[
            ("ADORG_CMD", "ou_create"),
            ("ADORG_DN", &rel),
            ("ADORG_DELEGATE", delegate),
            ("ADORG_EXISTS_OK", "1"),
        ],
    )
    .await
    .map(|m| (m.rel.clone(), m.ok()));
    audit(state, user, "ou.create", name, &res, |(rel, o)| {
        format!("{rel}; {}", msgs(o))
    });
    let (rel, ok) = res?;
    Ok((rel, ok.messages))
}

// ------------------------------------------------------------ moving objects --

pub async fn move_objects(
    state: &SharedState,
    user: &CurrentUser,
    req: &MoveObjectsRequest,
) -> Result<OkOut, AppError> {
    let target_label = format!("{}:{}", req.kind.as_str(), req.names.join(","));
    let res = async {
        if req.names.is_empty() {
            return Err(AppError::BadRequest("select at least one object".into()));
        }
        if req.names.len() > 500 {
            return Err(AppError::BadRequest("too many objects in one move".into()));
        }
        let mut names = Vec::new();
        for n in &req.names {
            let n = n.trim().trim_end_matches('$');
            match req.kind {
                ObjectKind::Computer => {
                    if !validate::is_netbios_name(n)
                        && !validate::is_hostname(&n.to_ascii_lowercase())
                    {
                        return Err(AppError::BadRequest(format!("invalid computer name {n:?}")));
                    }
                }
                _ => validate::posix_name(n, "name")?,
            }
            names.push(n.to_string());
        }
        let delegate = String::new();
        let (target, mut messages) = resolve_target(
            state,
            user,
            Some(&req.target),
            req.new_ou.as_deref(),
            &req.target,
            &delegate,
        )
        .await?;
        if target.is_empty() {
            return Err(AppError::BadRequest(
                "choose a target OU (objects cannot be moved to the domain root)".into(),
            ));
        }
        let m = mutate(
            state,
            &[
                ("ADORG_CMD", "move_objects"),
                ("ADORG_KIND", req.kind.as_str()),
                ("ADORG_NAMES", &names.join("\n")),
                ("ADORG_DN", &target),
            ],
        )
        .await?;
        messages.extend(m.messages.clone());
        Ok(OkOut {
            ok: true,
            messages,
            changed: m.changed,
        })
    }
    .await;
    let mut res = res;
    if let (ObjectKind::Group, Ok(o)) = (req.kind, &mut res) {
        if o.changed {
            let names: Vec<String> = req.names.iter().map(|n| n.trim().to_string()).collect();
            let extra = reapply_for_moved_login_groups(state, user, &names).await;
            o.messages.extend(extra);
        }
    }
    audit(state, user, "object.move", &target_label, &res, |o| {
        format!("to {}; {}", req.target, msgs(o))
    });
    res
}

// ---------------------------------------------------------------- GPO links --

async fn edit_links(
    state: &SharedState,
    rel: &str,
    edit: impl FnOnce(&mut Vec<GpLink>, &[GpoInfo]) -> Result<bool, AppError>,
) -> Result<OkOut, AppError> {
    let rel = validate::container_path(rel)?;
    let raw = adorg(state, &[("ADORG_CMD", "list")]).await?;
    let list: RawList = serde_json::from_str(raw.trim())
        .map_err(|e| AppError::Internal(format!("organization listing: {e}")))?;
    let current = if rel.is_empty() {
        list.domain_gplink.clone()
    } else {
        list.ous
            .iter()
            .find(|o| dn::same_rel_dn(&o.rel, &rel))
            .ok_or_else(|| AppError::NotFound(format!("OU {rel} not found")))?
            .gplink
            .clone()
    };
    let mut links = gplink::parse(&current)?;
    if !edit(&mut links, &list.gpos)? {
        return Ok(OkOut {
            ok: true,
            messages: vec!["no change".into()],
            changed: false,
        });
    }
    let value = gplink::serialize(&links);
    let m = mutate(
        state,
        &[
            ("ADORG_CMD", "gplink_set"),
            ("ADORG_DN", &rel),
            ("ADORG_GPLINK", &value),
        ],
    )
    .await?;
    Ok(m.ok())
}

fn find_gpo<'a>(gpos: &'a [GpoInfo], guid: &str) -> Result<&'a GpoInfo, AppError> {
    if !gplink::is_gpo_guid(guid) {
        return Err(AppError::BadRequest(format!("invalid GPO id {guid:?}")));
    }
    gpos.iter()
        .find(|g| g.guid.eq_ignore_ascii_case(guid))
        .ok_or_else(|| AppError::NotFound(format!("no such GPO {guid}")))
}

/// Link a GPO to an OU (or the domain when `rel` is empty), or change the
/// flags of an existing link. Only the `gPLink` attribute changes.
pub async fn link_gpo(
    state: &SharedState,
    user: &CurrentUser,
    rel: &str,
    req: &GpoLinkRequest,
) -> Result<OkOut, AppError> {
    let mut name = String::new();
    let res = edit_links(state, rel, |links, gpos| {
        let g = find_gpo(gpos, &req.gpo)?;
        name = g.name.clone();
        Ok(gplink::upsert(
            links,
            GpLink {
                dn: g.dn.clone(),
                enforced: req.enforced,
                disabled: req.disabled,
            },
        ))
    })
    .await;
    audit(state, user, "gpo.link", rel, &res, |o| {
        format!(
            "{} {name} enforced={} disabled={} changed={}",
            req.gpo, req.enforced, req.disabled, o.changed
        )
    });
    res
}

pub async fn unlink_gpo(
    state: &SharedState,
    user: &CurrentUser,
    rel: &str,
    guid: &str,
) -> Result<OkOut, AppError> {
    let res = edit_links(state, rel, |links, _| {
        if !gplink::is_gpo_guid(guid) {
            return Err(AppError::BadRequest(format!("invalid GPO id {guid:?}")));
        }
        // match by GUID so a link to a deleted GPO can be removed too
        let n = links.len();
        links.retain(|l| !l.guid().is_some_and(|g| g.eq_ignore_ascii_case(guid)));
        if links.len() == n {
            return Err(AppError::NotFound(format!("{guid} is not linked here")));
        }
        Ok(true)
    })
    .await;
    audit(state, user, "gpo.unlink", rel, &res, |o| {
        format!("{guid} changed={}", o.changed)
    });
    res
}

// ------------------------------------------------------- distribution lists --

/// Create a distribution list (no gidNumber). Security groups go through
/// `adposix group ensure` in `ad.rs`.
pub async fn create_list(
    state: &SharedState,
    req: &CreateGroupRequest,
    ou: &str,
) -> Result<OkOut, AppError> {
    validate::posix_name(&req.name, "group name")?;
    validate::short_text(&req.description, "description")?;
    let mail = req.mail.as_deref().map(str::trim).unwrap_or_default();
    if mail.is_empty() {
        return Err(AppError::BadRequest(
            "a distribution list needs a mail address".into(),
        ));
    }
    validate::mail(mail)?;
    let scope = match req.scope {
        GroupScope::Global => "global",
        GroupScope::Universal => "universal",
        GroupScope::DomainLocal => {
            return Err(AppError::BadRequest(
                "distribution lists are global or universal".into(),
            ))
        }
    };
    let manager = req.managed_by.as_deref().map(str::trim).unwrap_or_default();
    if !manager.is_empty() {
        validate::posix_name(manager, "manager")?;
    }
    Ok(mutate(
        state,
        &[
            ("ADORG_CMD", "group_create"),
            ("ADORG_NAME", &req.name),
            ("ADORG_SCOPE", scope),
            ("ADORG_MAIL", mail),
            ("ADORG_DESCRIPTION", req.description.trim()),
            ("ADORG_MANAGER", manager),
            (
                "ADORG_OU",
                if ou.eq_ignore_ascii_case("CN=Users") {
                    ""
                } else {
                    ou
                },
            ),
        ],
    )
    .await?
    .ok())
}

// ------------------------------------------------------------ mail contacts --

/// Create a mail contact (AD `contact` object with `mail`).
pub async fn create_contact(
    state: &SharedState,
    user: &CurrentUser,
    req: &adctl_core::CreateContactRequest,
) -> Result<OkOut, AppError> {
    let res: Result<OkOut, AppError> = async {
        validate::contact_name(&req.name)?;
        let mail = req.mail.trim();
        validate::mail(mail)?;
        validate::short_text(&req.display_name, "display name")?;
        validate::short_text(&req.description, "description")?;
        let ou = match req.ou.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            Some(o) => validate::container_path_not_root(o)?,
            None => state.config.groups_ou.clone(),
        };
        Ok(mutate(
            state,
            &[
                ("ADORG_CMD", "contact_create"),
                ("ADORG_NAME", &req.name),
                ("ADORG_MAIL", mail),
                ("ADORG_DISPLAY", req.display_name.trim()),
                ("ADORG_DESCRIPTION", req.description.trim()),
                ("ADORG_OU", &ou),
            ],
        )
        .await?
        .ok())
    }
    .await;
    audit(state, user, "contact.create", &req.name, &res, msgs);
    res
}

/// Delete a mail contact; its list memberships go with it.
pub async fn delete_contact(
    state: &SharedState,
    user: &CurrentUser,
    name: &str,
) -> Result<OkOut, AppError> {
    let res: Result<OkOut, AppError> = async {
        validate::contact_name(name)?;
        Ok(mutate(
            state,
            &[("ADORG_CMD", "contact_delete"), ("ADORG_NAME", name)],
        )
        .await?
        .ok())
    }
    .await;
    audit(state, user, "contact.delete", name, &res, msgs);
    res
}

/// Add or remove a mail contact as a member of a distribution list.
pub async fn contact_member(
    state: &SharedState,
    list: &str,
    contact: &str,
    add: bool,
) -> Result<OkOut, AppError> {
    validate::posix_name(list, "group name")?;
    validate::contact_name(contact)?;
    Ok(mutate(
        state,
        &[
            ("ADORG_CMD", "contact_member"),
            ("ADORG_NAME", list),
            ("ADORG_MEMBER", contact),
            ("ADORG_OP", if add { "add" } else { "remove" }),
        ],
    )
    .await?
    .ok())
}

/// Convert security <-> distribution. Refused when the group is referenced in
/// the access policy (a distribution list can grant nothing).
pub async fn convert_group(
    state: &SharedState,
    user: &CurrentUser,
    name: &str,
    req: &ConvertGroupRequest,
) -> Result<OkOut, AppError> {
    let res = async {
        validate::posix_name(name, "group name")?;
        let mail = req.mail.as_deref().map(str::trim).unwrap_or_default();
        if req.kind == GroupKind::Distribution {
            if !mail.is_empty() {
                validate::mail(mail)?;
            }
            let doc = crate::files::load_policy(state)?;
            let lists: BTreeSet<String> = [name.to_string()].into();
            let uses = adctl_core::policy::distribution_list_uses(&doc.policy, &lists);
            if !uses.is_empty() {
                return Err(AppError::Conflict(format!(
                    "{name} is referenced in the access policy ({}); remove it from the policy before converting it to a distribution list",
                    uses.join(", ")
                )));
            }
            if name == state.config.admin_group || name == state.config.viewer_group {
                return Err(AppError::Conflict(format!(
                    "{name} is an adctl role group; it must stay a security group"
                )));
            }
        }
        let kind = match req.kind {
            GroupKind::Security => "security",
            GroupKind::Distribution => "distribution",
        };
        let mut out = mutate(
            state,
            &[
                ("ADORG_CMD", "group_convert"),
                ("ADORG_NAME", name),
                ("ADORG_KIND", kind),
                ("ADORG_MAIL", mail),
            ],
        )
        .await?
        .ok();
        if req.kind == GroupKind::Security {
            // back to a security group: give it a POSIX gid again
            match crate::ad::ensure_posix_group(state, name).await {
                Ok(o) => out.messages.extend(o.messages),
                Err(e) => out
                    .messages
                    .push(format!("no gidNumber allocated yet: {e}")),
            }
        }
        Ok(out)
    }
    .await;
    audit(state, user, "group.convert", name, &res, msgs);
    res
}

pub async fn delete_group(
    state: &SharedState,
    name: &str,
    force_members: bool,
) -> Result<OkOut, AppError> {
    validate::posix_name(name, "group name")?;
    Ok(mutate(
        state,
        &[
            ("ADORG_CMD", "group_delete"),
            ("ADORG_NAME", name),
            ("ADORG_FORCE", if force_members { "1" } else { "0" }),
        ],
    )
    .await?
    .ok())
}

/// Low-level OU creation for the team wizard (marker + manager).
pub async fn create_team_ou(
    state: &SharedState,
    rel: &str,
    description: &str,
    slug: &str,
    manager: &str,
) -> Result<OkOut, AppError> {
    Ok(mutate(
        state,
        &[
            ("ADORG_CMD", "ou_create"),
            ("ADORG_DN", rel),
            ("ADORG_DESCRIPTION", description),
            ("ADORG_TEAM", slug),
            ("ADORG_MANAGER", manager),
        ],
    )
    .await?
    .ok())
}

/// Make sure a plain parent OU exists (e.g. `OU=Teams`).
pub async fn ensure_plain_ou(state: &SharedState, rel: &str) -> Result<OkOut, AppError> {
    let rel = validate::container_path_not_root(rel)?;
    // create every missing level, outermost first
    let rdns = dn::parse_rel_dn(&rel)?;
    let mut out = OkOut {
        ok: true,
        messages: vec![],
        changed: false,
    };
    for i in (0..rdns.len()).rev() {
        let level = dn::rel_dn_string(&rdns[i..]);
        if !level.to_ascii_uppercase().starts_with("OU=") {
            continue;
        }
        let m = mutate(
            state,
            &[
                ("ADORG_CMD", "ou_create"),
                ("ADORG_DN", &level),
                ("ADORG_EXISTS_OK", "1"),
            ],
        )
        .await?;
        out.changed |= m.changed;
        out.messages.extend(m.messages);
    }
    Ok(out)
}

// -------------------------------------------------- inventory: computer OUs --

/// Validate a computer-OU choice for Linux machines and apply the join
/// delegation; returns the relative DN to write as `ad_computer_ou`.
pub async fn linux_computer_ou(
    state: &SharedState,
    user: &CurrentUser,
    ou: Option<&str>,
    new_ou: Option<&str>,
) -> Result<Option<(String, Vec<String>)>, AppError> {
    let chosen = ou.map(str::trim).filter(|s| !s.is_empty());
    let new_name = new_ou.map(str::trim).filter(|s| !s.is_empty());
    if chosen.is_none() && new_name.is_none() {
        return Ok(None);
    }
    let (rel, messages) = resolve_target(
        state,
        user,
        chosen,
        new_name,
        &state.config.linux_ou,
        &state.config.linux_join_account,
    )
    .await?;
    if !rel.to_ascii_uppercase().starts_with("OU=") {
        return Err(AppError::BadRequest(format!(
            "{} cannot be used for Linux machines: choose an organizational unit (the join account needs a delegation, which CN= containers do not get)",
            if rel.is_empty() { "the domain root" } else { &rel }
        )));
    }
    Ok(Some((rel, messages)))
}

/// Set or clear the per-group `ad_computer_ou` in hosts.yml.
pub async fn set_group_computer_ou(
    state: &SharedState,
    user: &CurrentUser,
    group: &str,
    ou: Option<&str>,
    new_ou: Option<&str>,
) -> Result<OkOut, AppError> {
    let res = async {
        validate::inventory_group(group)?;
        let chosen = linux_computer_ou(state, user, ou, new_ou).await?;
        let _g = state.files_lock.lock().await;
        let (text, _) = crate::files::load_inventory(state)?;
        let value = chosen.as_ref().map(|(r, _)| r.as_str());
        let new = adctl_core::inventory::set_group_var(&text, group, COMPUTER_OU_VAR, value)?;
        let changed = new != text;
        if changed {
            crate::files::write_hosts(state, &new)?;
            crate::files::commit_hosts(
                state,
                &format!(
                    "inventory: {COMPUTER_OU_VAR} of group {group} set via adctl by {}",
                    user.username
                ),
            )
            .await;
        }
        let note = match value {
            Some(v) => format!("new machines of inventory group {group} join into {v}"),
            None => format!("inventory group {group} uses the inherited computer OU again"),
        };
        let mut messages = chosen.map(|(_, m)| m).unwrap_or_default();
        messages.push(note);
        Ok(OkOut {
            ok: true,
            messages,
            changed,
        })
    }
    .await;
    audit(state, user, "inventory.computer_ou", group, &res, msgs);
    res
}

/// Computer account name of an inventory host: the short host name.
pub fn computer_name_of(host: &str) -> String {
    host.split('.').next().unwrap_or(host).to_ascii_uppercase()
}

/// Set or clear `ad_computer_ou` of ONE existing inventory host and, when
/// asked, move its computer object there now. Without the move the value is
/// used at the next (re)join only; a joined machine stays where it is.
pub async fn set_host_computer_ou(
    state: &SharedState,
    user: &CurrentUser,
    host: &str,
    req: &adctl_core::HostComputerOuRequest,
) -> Result<OkOut, AppError> {
    let res = async {
        validate::hostname(host)?;
        {
            let (_, inv) = crate::files::load_inventory(state)?;
            let Some(h) = inv.host(host) else {
                return Err(AppError::NotFound(format!(
                    "host {host} is not in the inventory"
                )));
            };
            if h.is_dc() {
                return Err(AppError::BadRequest(format!(
                    "{host} is a domain controller; its account stays in OU=Domain Controllers"
                )));
            }
        }
        let chosen = linux_computer_ou(state, user, req.ou.as_deref(), req.new_ou.as_deref()).await?;
        let value = chosen.as_ref().map(|(r, _)| r.clone());
        let mut messages = chosen.map(|(_, m)| m).unwrap_or_default();
        let changed = {
            let _g = state.files_lock.lock().await;
            let (text, _) = crate::files::load_inventory(state)?;
            let new =
                adctl_core::inventory::set_host_var(&text, host, COMPUTER_OU_VAR, value.as_deref())?;
            let changed = new != text;
            if changed {
                crate::files::write_hosts(state, &new)?;
                crate::files::commit_hosts(
                    state,
                    &format!(
                        "inventory: {COMPUTER_OU_VAR} of host {host} set via adctl by {}",
                        user.username
                    ),
                )
                .await;
            }
            changed
        };
        messages.push(match &value {
            Some(v) => format!("{host}: {COMPUTER_OU_VAR} is now {v} (used when the machine joins)"),
            None => format!("{host} uses the computer OU of its group / the inventory default again"),
        });
        let mut moved = false;
        if req.move_now {
            match &value {
                None => messages.push(
                    "nothing moved: choose an OU to move the computer object".into(),
                ),
                Some(target) => {
                    let name = computer_name_of(host);
                    let m = move_objects(
                        state,
                        user,
                        &adctl_core::MoveObjectsRequest {
                            kind: adctl_core::ObjectKind::Computer,
                            names: vec![name.clone()],
                            target: target.clone(),
                            new_ou: None,
                        },
                    )
                    .await;
                    match m {
                        Ok(o) => {
                            moved = o.changed;
                            messages.extend(o.messages);
                        }
                        // not joined yet: the inventory value is all there is to do
                        Err(AppError::BadRequest(e)) | Err(AppError::NotFound(e))
                            if e.contains("no such computer") =>
                        {
                            messages.push(format!(
                                "no computer account {name} exists yet: nothing to move, the machine will join into {target}"
                            ));
                        }
                        Err(e) => return Err(e),
                    }
                }
            }
        }
        Ok(OkOut {
            ok: true,
            messages,
            changed: changed || moved,
        })
    }
    .await;
    audit(state, user, "inventory.host_computer_ou", host, &res, msgs);
    res
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn computer_names() {
        assert_eq!(computer_name_of("web01.ad.example.com"), "WEB01");
        assert_eq!(computer_name_of("client1"), "CLIENT1");
    }

    #[test]
    fn error_classification() {
        assert!(matches!(
            classify("OU=x already exists".into()),
            AppError::Conflict(_)
        ));
        assert!(matches!(
            classify("OU=x is not empty (2 object(s) inside); move or delete them first".into()),
            AppError::Conflict(_)
        ));
        assert!(matches!(
            classify(
                "CN=Users is a system container, not an organizational unit; it cannot be changed"
                    .into()
            ),
            AppError::Conflict(_)
        ));
        assert!(matches!(
            classify("OU=x is protected from accidental deletion; clear that flag".into()),
            AppError::Conflict(_)
        ));
        assert!(matches!(
            classify("OU OU=x not found".into()),
            AppError::NotFound(_)
        ));
        assert!(matches!(
            classify("no such GPO: x".into()),
            AppError::NotFound(_)
        ));
        assert!(matches!(
            classify("bad mail address".into()),
            AppError::BadRequest(_)
        ));
        assert!(matches!(
            classify("Traceback (most recent call last): boom".into()),
            AppError::Internal(_)
        ));
    }

    #[test]
    fn link_views_resolve_names() {
        let gpos = vec![GpoInfo {
            guid: "{31B2F340-016D-11D2-945F-00C04FB984F9}".into(),
            name: "Default Domain Policy".into(),
            dn: "CN={31B2F340-016D-11D2-945F-00C04FB984F9},CN=Policies,CN=System,DC=x".into(),
        }];
        let v = link_views(
            "[LDAP://cn={31B2F340-016D-11D2-945F-00C04FB984F9},cn=policies,cn=system,DC=x;2][LDAP://CN={AAAAAAAA-016D-11D2-945F-00C04FB984F9},CN=Policies,CN=System,DC=x;1]",
            &gpos,
        );
        assert_eq!(v.len(), 2);
        assert_eq!(v[0].name, "Default Domain Policy");
        assert!(v[0].enforced && !v[0].disabled && !v[0].missing);
        assert!(v[1].missing && v[1].disabled);
        assert_eq!(v[1].gpo, "{AAAAAAAA-016D-11D2-945F-00C04FB984F9}");
        assert!(link_views("garbage", &gpos).is_empty());
    }
}
