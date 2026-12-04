//! Integration test of the API client against the running `adctl-server`
//! and the Podman lab. Ignored by default:
//!
//!     cargo test -p adctl-gui --test live -- --ignored --nocapture
//!
//! Needs the lab (`tests/lab/state/user_<name>` passwords, read from files
//! and never printed) and `https://10.0.11.14:8443` (override `ADCTL_URL`).
//! Creates `linux-guitest-<tag>` and user `guitest<tag>`, removes them again
//! with `samba-tool` inside `dc1` at the end (the API has no delete).

use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, Instant};

use adctl_core::*;
use adctl_gui::{Client, Error, Fingerprint};

fn url() -> String {
    std::env::var("ADCTL_URL").unwrap_or_else(|_| "https://10.0.11.14:8443".into())
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("repo root")
}

fn lab_password(user: &str) -> String {
    let p = repo_root()
        .join("tests/lab/state")
        .join(format!("user_{user}"));
    std::fs::read_to_string(&p)
        .unwrap_or_else(|e| panic!("read {}: {e}", p.display()))
        .trim_end_matches(['\r', '\n'])
        .to_string()
}

fn random_tag() -> String {
    let mut b = [0u8; 4];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| std::io::Read::read_exact(&mut f, &mut b))
        .expect("urandom");
    hex::encode(b)
}

fn random_password() -> String {
    let mut b = [0u8; 12];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| std::io::Read::read_exact(&mut f, &mut b))
        .expect("urandom");
    format!("Gt-{}-9x!", hex::encode(b))
}

/// SHA-256 of the DER certificate in `admin/state/tls/cert.pem`, to check
/// that the probe reports the real server certificate.
fn expected_fingerprint() -> Option<Fingerprint> {
    let pem = std::fs::read_to_string(repo_root().join("admin/state/tls/cert.pem")).ok()?;
    let b64: String = pem
        .lines()
        .filter(|l| !l.starts_with("-----"))
        .collect::<Vec<_>>()
        .join("");
    let der = base64_decode(&b64)?;
    Some(Fingerprint::of_der(&der))
}

fn base64_decode(s: &str) -> Option<Vec<u8>> {
    const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = Vec::new();
    let mut buf = 0u32;
    let mut bits = 0;
    for c in s.bytes() {
        if c == b'=' {
            break;
        }
        let v = T.iter().position(|t| *t == c)? as u32;
        buf = (buf << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((buf >> bits) as u8);
            buf &= (1 << bits) - 1;
        }
    }
    Some(out)
}

fn dc_cleanup(args: &[&str]) {
    let st = Command::new("podman")
        .arg("exec")
        .arg("dc1")
        .args(args)
        .output();
    match st {
        Ok(o) if o.status.success() => eprintln!("cleanup: {} ok", args.join(" ")),
        Ok(o) => eprintln!(
            "cleanup: {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&o.stderr).trim()
        ),
        Err(e) => eprintln!("cleanup: podman: {e}"),
    }
}

async fn login(fp: Fingerprint, user: &str) -> (Arc<Client>, Result<Me, Error>) {
    let c = Arc::new(Client::new(&url(), fp).expect("client"));
    let pw = lab_password(user);
    let me = c.login(user, &pw).await;
    (c, me)
}

#[tokio::test]
#[ignore = "needs the running adctl-server and the Podman lab"]
async fn live_server_round_trip() {
    let url = url();
    eprintln!("server: {url}");

    // ---- certificate pinning -------------------------------------------------
    let fp = Client::probe(&url).await.expect("probe");
    eprintln!("presented fingerprint: {fp}");
    if let Some(expected) = expected_fingerprint() {
        assert_eq!(fp, expected, "probe must report the server's cert.pem");
    } else {
        eprintln!("admin/state/tls/cert.pem not readable; skipping fingerprint cross-check");
    }
    let wrong = Client::new(&url, Fingerprint::of_der(b"not the server certificate")).unwrap();
    let err = wrong.login("alice", "irrelevant").await.unwrap_err();
    match &err {
        Error::PinMismatch { expected, actual } => {
            assert_eq!(*actual, fp);
            assert_ne!(*expected, fp);
            eprintln!("bad pin rejected: {err}");
        }
        other => panic!("expected PinMismatch, got {other:?}"),
    }

    // ---- bob is not allowed at all ---------------------------------------------
    let (_, bob) = login(fp, "bob").await;
    let e = bob.expect_err("bob must not log in");
    assert_eq!(e.status(), Some(403), "{e}");
    eprintln!("bob: {e}");

    // ---- alice (admin) -----------------------------------------------------------
    let (alice, me) = login(fp, "alice").await;
    let me = me.expect("alice login");
    assert_eq!(me.username, "alice");
    assert_eq!(me.role, Role::Admin);
    assert!(alice.can_write());
    let me2 = alice.refresh_me().await.expect("GET /me");
    assert_eq!(me2.csrf_token, me.csrf_token);

    let users = alice.users().await.expect("users");
    assert!(
        users.iter().any(|u| u.name == "alice"),
        "alice in {users:?}"
    );
    let groups = alice.groups().await.expect("groups");
    assert!(groups.iter().any(|g| g.name == "linux-users"));
    let dir = alice.directory().await.expect("directory");
    assert_eq!(dir.users.len(), users.len());

    // ---- create group, membership ------------------------------------------------
    let tag = random_tag();
    let group = format!("linux-guitest-{tag}");
    let user = format!("guitest{tag}");
    let created = alice
        .create_group(&CreateGroupRequest {
            name: group.clone(),
            description: "adctl-gui live test".into(),
            ..Default::default()
        })
        .await;
    let created = created.expect("create group");
    assert!(created.ok && created.changed, "{created:?}");

    let outcome = async {
        let r = alice.add_member(&group, "carol").await?;
        assert!(r.ok, "{r:?}");
        let g = alice
            .groups()
            .await?
            .into_iter()
            .find(|g| g.name == group)
            .expect("new group listed");
        assert_eq!(g.members, vec!["carol".to_string()]);
        assert_eq!(g.description, "adctl-gui live test");
        assert!(g.gid >= 200000, "gid allocated in range: {}", g.gid);

        // duplicate add is a no-op, not an error
        let again = alice.add_member(&group, "carol").await?;
        assert!(!again.changed, "{again:?}");

        let r = alice.remove_member(&group, "carol").await?;
        assert!(r.ok, "{r:?}");
        let g = alice
            .groups()
            .await?
            .into_iter()
            .find(|g| g.name == group)
            .unwrap();
        assert!(g.members.is_empty());

        // ---- user: create, edit home/shell, disable/enable, reset password ----
        let pw = random_password();
        let r = alice
            .create_user(&CreateUserRequest {
                name: user.clone(),
                password: pw.clone(),
                given: "Gui".into(),
                surname: "Test".into(),
                primary_group: None,
                home: None,
                shell: None,
                ..Default::default()
            })
            .await?;
        assert!(r.ok, "{r:?}");
        let u = alice
            .users()
            .await?
            .into_iter()
            .find(|u| u.name == user)
            .expect("new user listed");
        assert!(u.enabled);
        assert_eq!(u.shell, "/bin/bash");
        assert_eq!(u.home, format!("/home/{user}"));

        let r = alice
            .update_user(
                &user,
                &UpdateUserRequest {
                    home: Some(format!("/srv/home/{user}")),
                    shell: Some("/bin/sh".into()),
                },
            )
            .await?;
        assert!(r.ok && r.changed, "{r:?}");
        let u = alice
            .users()
            .await?
            .into_iter()
            .find(|u| u.name == user)
            .unwrap();
        assert_eq!(u.shell, "/bin/sh");
        assert_eq!(u.home, format!("/srv/home/{user}"));

        // validation errors come back as 400 with the server's message
        let e = alice
            .update_user(
                &user,
                &UpdateUserRequest {
                    home: Some("relative/path".into()),
                    shell: None,
                },
            )
            .await
            .unwrap_err();
        assert_eq!(e.status(), Some(400), "{e}");
        let e = alice
            .update_user(
                "nosuchuser-zz",
                &UpdateUserRequest {
                    home: None,
                    shell: Some("/bin/sh".into()),
                },
            )
            .await
            .unwrap_err();
        assert_eq!(e.status(), Some(404), "{e}");

        let r = alice.disable_user(&user).await?;
        assert!(r.ok);
        let u = alice
            .users()
            .await?
            .into_iter()
            .find(|u| u.name == user)
            .unwrap();
        assert!(!u.enabled);
        let r = alice.enable_user(&user).await?;
        assert!(r.ok);
        let r = alice
            .set_password(
                &user,
                &SetPasswordRequest {
                    password: random_password(),
                    must_change: true,
                },
            )
            .await?;
        assert!(r.ok, "{r:?}");
        // the AD password policy rejects a trivial password
        let e = alice
            .set_password(
                &user,
                &SetPasswordRequest {
                    password: "short".into(),
                    must_change: false,
                },
            )
            .await
            .unwrap_err();
        assert_eq!(e.status(), Some(400), "{e}");
        eprintln!("policy error surfaced as: {e}");

        // ---- read-only views -----------------------------------------------------
        let policy = alice.policy().await?;
        assert!(!policy.inventory_groups.is_empty());
        assert!(policy.problems.is_empty(), "{:?}", policy.problems);
        let first_host = policy
            .hosts
            .first()
            .expect("hosts in policy view")
            .host
            .clone();
        let eff = alice.effective(&first_host).await?;
        assert_eq!(eff.host, first_host);
        let hosts = alice.hosts().await?;
        assert!(hosts.iter().any(|h| h.host.name == first_host));
        let dcs = alice.dcs().await?;
        assert!(!dcs.dcs.is_empty());
        assert!(!dcs.fsmo.is_empty());
        let audit = alice.posix_audit().await?;
        eprintln!(
            "posix audit ok={} problems={}",
            audit.ok,
            audit.problems.len()
        );
        let key = alice.ssh_public_key().await?;
        assert!(key.public_key.starts_with("ssh-ed25519 "));

        // ---- permissions by group ---------------------------------------------
        let report = alice.permissions().await?;
        assert_eq!(report.admin_group, "linux-identity-admins");
        assert!(report
            .groups
            .iter()
            .any(|g| g.name == "linux-identity-admins" && g.role == Some(Role::Admin)));
        let admins = report
            .groups
            .iter()
            .find(|g| g.name == "linux-admins-production")
            .expect("linux-admins-production in report");
        assert_eq!(admins.sudo_level, SudoLevel::Full);
        assert_eq!(admins.sudo[0].hosts, vec!["client1", "client2"]);
        assert!(!admins.sudo[0].hosts.iter().any(|h| h == "client3"));
        assert!(admins.in_ad && admins.gid.is_some());
        // the live-test group exists in AD, is linux-* and grants nothing
        let mine = alice.group_permissions(&group).await?;
        assert!(mine.in_ad && !mine.referenced_in_policy && mine.sudo_level == SudoLevel::None);
        assert!(mine.notes.iter().any(|n| n.starts_with("Grants nothing")));
        let e = alice.group_permissions("nosuchgroup-zz").await.unwrap_err();
        assert_eq!(e.status(), Some(404), "{e}");
        eprintln!("permissions: {} groups", report.groups.len());
        let _ = alice.onboardings().await?;

        // ---- jobs and SSE replay --------------------------------------------------
        let jobs = alice.jobs().await?;
        if let Some(j) = jobs.iter().find(|j| j.status != JobStatus::Running) {
            let detail = alice.job(&j.id).await?;
            let mut lines = 0usize;
            let mut done = None;
            let started = Instant::now();
            let status = alice
                .stream_job(&j.id, |ev| match ev.event.as_str() {
                    "line" => lines += 1,
                    "done" => done = Some(ev.data),
                    _ => {}
                })
                .await?;
            assert!(started.elapsed() < Duration::from_secs(30));
            assert_eq!(status, done);
            assert_eq!(
                done.as_deref(),
                Some(match j.status {
                    JobStatus::Succeeded => "succeeded",
                    JobStatus::Failed => "failed",
                    JobStatus::Running => "running",
                })
            );
            assert_eq!(lines, detail.output.len(), "SSE replay matches job output");
            eprintln!("job {} replayed {lines} lines, done={done:?}", j.id);
        } else {
            eprintln!("no finished job in history; SSE replay not exercised");
        }

        // ---- audit log has our actions --------------------------------------------
        let audit = alice.audit(50).await?;
        assert!(audit
            .iter()
            .any(|a| a.action == "group.create" && a.target == group && a.user == "alice"));
        assert!(audit
            .iter()
            .any(|a| a.action == "user.update" && a.target == user));

        // ---- organization, distribution list, team ------------------------------------
        let org = alice.organization().await?;
        assert!(org.ou("CN=Users").is_some_and(|o| o.system && o.usable));
        let ou_name = format!("GuiTest {tag}");
        let ou = alice
            .create_ou(&CreateOuRequest {
                name: ou_name.clone(),
                delegate_linux_join: true,
                ..Default::default()
            })
            .await?;
        assert_eq!(ou.rel, format!("OU={ou_name}"));
        let e = alice
            .update_ou(
                "CN=Users",
                &UpdateOuRequest {
                    name: Some("Nope".into()),
                    ..Default::default()
                },
            )
            .await
            .unwrap_err();
        assert_eq!(e.status(), Some(409), "{e}");
        let moved = alice
            .move_objects(&MoveObjectsRequest {
                kind: ObjectKind::User,
                names: vec![user.clone()],
                target: ou.rel.clone(),
                new_ou: None,
            })
            .await?;
        assert!(moved.changed, "{moved:?}");
        let e = alice.delete_ou(&ou.rel).await.unwrap_err();
        assert_eq!(
            e.status(),
            Some(409),
            "non-empty OU must not be deleted: {e}"
        );
        let list = format!("dl-guitest-{tag}");
        alice
            .create_group(&CreateGroupRequest {
                name: list.clone(),
                kind: GroupKind::Distribution,
                mail: Some(format!("{list}@ad.example.com")),
                ou: Some(ou.rel.clone()),
                ..Default::default()
            })
            .await?;
        let g = alice.groups().await?;
        let l = g.iter().find(|x| x.name == list).expect("list listed");
        assert!(l.kind.is_distribution() && l.gid == 0 && l.ou == ou.rel);
        let gpo = &org.gpos[0];
        alice
            .link_gpo(
                &ou.rel,
                &GpoLinkRequest {
                    gpo: gpo.guid.clone(),
                    enforced: true,
                    disabled: false,
                },
            )
            .await?;
        let org2 = alice.organization().await?;
        let o = org2.ou(&ou.rel).expect("new OU listed");
        assert!(o.gp_links.len() == 1 && o.gp_links[0].enforced);
        assert!(o
            .join_delegations
            .contains(&org.defaults.linux_join_account));
        assert_eq!((o.counts.users, o.counts.groups), (1, 1));
        alice.unlink_gpo(&ou.rel, &gpo.guid).await?;
        let team = alice
            .create_team(&CreateTeamRequest {
                name: format!("Gui Team {tag}"),
                slug: Some(format!("gui-{tag}")),
                create_list: true,
                members: vec![user.clone()],
                ..Default::default()
            })
            .await?;
        assert_eq!(
            team.group.as_ref().map(|g| g.members.clone()),
            Some(vec![user.clone()])
        );
        assert!(team.list.is_some());
        assert!(alice
            .teams()
            .await?
            .teams
            .iter()
            .any(|t| t.slug == team.slug));
        let e = alice
            .remove_team(&team.slug, &RemoveTeamRequest::default())
            .await
            .unwrap_err();
        assert_eq!(e.status(), Some(409), "{e}");
        alice
            .remove_team(
                &team.slug,
                &RemoveTeamRequest {
                    remove_members: true,
                    move_contents_to: None,
                },
            )
            .await?;
        // the wizard created the default parent OU=Teams; drop it again if empty
        let _ = alice.delete_ou("OU=Teams").await;
        // tidy up: list, user back to CN=Users, OU
        alice.delete_group(&list).await?;
        alice
            .move_objects(&MoveObjectsRequest {
                kind: ObjectKind::User,
                names: vec![user.clone()],
                target: "CN=Users".into(),
                new_ou: None,
            })
            .await?;
        alice.delete_ou(&ou.rel).await?;
        eprintln!("organization/list/team round trip ok ({})", ou.rel);

        // ---- carol (viewer): reads work, every mutation is 403 --------------------
        let (carol, me) = login(fp, "carol").await;
        let me = me.expect("carol login");
        assert_eq!(me.role, Role::Viewer);
        assert!(!carol.can_write());
        assert!(!carol.users().await?.is_empty());
        let e = carol
            .create_group(&CreateGroupRequest {
                name: "linux-guitest-carol".into(),
                ..Default::default()
            })
            .await
            .unwrap_err();
        assert!(e.is_forbidden(), "{e}");
        eprintln!("carol create_group: {e}");
        assert!(!carol.organization().await?.ous.is_empty());
        let e = carol
            .create_ou(&CreateOuRequest {
                name: "viewer-try".into(),
                ..Default::default()
            })
            .await
            .unwrap_err();
        assert!(e.is_forbidden(), "{e}");
        let e = carol.add_member(&group, "bob").await.unwrap_err();
        assert!(e.is_forbidden(), "{e}");
        let e = carol.disable_user(&user).await.unwrap_err();
        assert!(e.is_forbidden(), "{e}");
        let e = carol.policy_preview().await.unwrap_err();
        assert!(e.is_forbidden(), "{e}");
        let e = carol.backup().await.unwrap_err();
        assert!(e.is_forbidden(), "{e}");
        carol.logout().await?;
        let e = carol.users().await.unwrap_err();
        assert!(matches!(e, Error::NotLoggedIn), "{e:?}");

        // ---- logout invalidates the server session ----------------------------------
        let cookie_client = Arc::clone(&alice);
        alice.logout().await?;
        let e = cookie_client.users().await.unwrap_err();
        assert!(matches!(e, Error::NotLoggedIn), "{e:?}");
        Ok::<(), Error>(())
    }
    .await;

    // ---- cleanup (best effort, never hides the real outcome) --------------------
    dc_cleanup(&["samba-tool", "user", "delete", &user]);
    dc_cleanup(&["samba-tool", "group", "delete", &group]);

    outcome.expect("live round trip");
}
