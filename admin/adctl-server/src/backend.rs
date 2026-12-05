//! Where DC commands run. Everything adctl does on a domain controller
//! (adposix, samba-tool, dc-health, kinit, the python helpers) is "run this
//! argv inside DC *name*, optionally with these environment variables and
//! this stdin". Two implementations:
//!
//! * [`Backend::Podman`]: `podman exec [-i] [-e K=V]… <container> argv` on
//!   this host (the lab and the installer's single-host deployment);
//! * [`Backend::Kubernetes`]: the `pods/exec` subresource of the Kubernetes
//!   API over a websocket (kube-rs), addressed as *namespace/pod/container*.
//!   No `kubectl` binary is involved; the credentials are the pod's
//!   ServiceAccount token in-cluster or `$KUBECONFIG` outside.
//!
//! Secrets travel on stdin in both cases: never in argv, never in the
//! environment of a process on this host, never in logs.

use std::time::Duration;

use crate::cmd::{self, CmdError, Output};
use crate::config::Config;
use crate::kube::Kube;

/// Selected with `--backend` / `ADCTL_BACKEND`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, clap::ValueEnum, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum BackendKind {
    /// `podman exec` into DC containers on this host.
    #[default]
    Podman,
    /// Kubernetes `pods/exec` into DC pods.
    Kubernetes,
}

impl BackendKind {
    pub fn as_str(self) -> &'static str {
        match self {
            BackendKind::Podman => "podman",
            BackendKind::Kubernetes => "kubernetes",
        }
    }
}

pub enum Backend {
    Podman,
    Kubernetes(Kube),
}

impl Backend {
    /// Build the backend the configuration asks for. The Kubernetes client is
    /// created here (API server address, credentials), but nothing is sent
    /// until the first command.
    pub async fn from_config(cfg: &Config) -> Result<Self, String> {
        match cfg.backend {
            BackendKind::Podman => Ok(Backend::Podman),
            BackendKind::Kubernetes => {
                validate_k8s_name(&cfg.k8s_namespace, "namespace")?;
                validate_k8s_name(&cfg.k8s_container, "container")?;
                for dc in &cfg.dcs {
                    validate_k8s_name(dc, "pod")?;
                }
                Kube::connect(&cfg.k8s_namespace, &cfg.k8s_container)
                    .await
                    .map(Backend::Kubernetes)
            }
        }
    }

    pub fn kind(&self) -> BackendKind {
        match self {
            Backend::Podman => BackendKind::Podman,
            Backend::Kubernetes(_) => BackendKind::Kubernetes,
        }
    }

    pub fn kube(&self) -> Option<&Kube> {
        match self {
            Backend::Podman => None,
            Backend::Kubernetes(k) => Some(k),
        }
    }

    /// Human-readable description of how `dc` is reached (for probe labels).
    pub fn describe(&self, dc: &str) -> String {
        match self {
            Backend::Podman => format!("podman exec {dc}"),
            Backend::Kubernetes(k) => {
                format!("kubectl -n {} exec {dc} -c {}", k.namespace, k.container)
            }
        }
    }

    /// Run `args` inside DC `dc`. `env` is set for the command inside the DC
    /// only; `stdin` is written to it and closed (secrets go here).
    pub async fn run(
        &self,
        dc: &str,
        args: &[&str],
        env: &[(&str, &str)],
        stdin: Option<&[u8]>,
        timeout: Duration,
    ) -> Result<Output, CmdError> {
        match self {
            Backend::Podman => {
                let argv = cmd::podman_exec(dc, args, stdin.is_some(), env);
                cmd::run(&argv, stdin, timeout).await
            }
            Backend::Kubernetes(k) => {
                let command = kube_command(args, env)?;
                k.exec(dc, command, stdin, timeout).await
            }
        }
    }
}

/// The argv the pod runs for `args` with `env`. Kubernetes exec has no
/// "set a variable" option, so variables are applied by `env(1)` inside the
/// container (coreutils, present in the DC image). Names are checked to be
/// identifiers and values must not contain NUL or newline, so a value can
/// never be mistaken for another assignment or a command word.
pub fn kube_command(args: &[&str], env: &[(&str, &str)]) -> Result<Vec<String>, CmdError> {
    if args.is_empty() {
        return Err(CmdError::Backend("exec".into(), "empty command".into()));
    }
    for a in args {
        if a.contains('\0') {
            return Err(CmdError::Backend(
                args[0].to_string(),
                "NUL byte in argument".into(),
            ));
        }
    }
    let mut out = Vec::with_capacity(args.len() + 2 * env.len() + 1);
    if !env.is_empty() {
        out.push("env".to_string());
        for (k, v) in env {
            if !is_env_name(k) {
                return Err(CmdError::Backend(
                    args[0].to_string(),
                    format!("invalid environment variable name {k:?}"),
                ));
            }
            if v.contains('\0') || v.contains('\n') {
                return Err(CmdError::Backend(
                    args[0].to_string(),
                    format!("invalid value for {k}: control character"),
                ));
            }
            out.push(format!("{k}={v}"));
        }
    }
    out.extend(args.iter().map(|s| s.to_string()));
    Ok(out)
}

fn is_env_name(s: &str) -> bool {
    let mut chars = s.chars();
    match chars.next() {
        Some(c) if c == '_' || c.is_ascii_alphabetic() => {}
        _ => return false,
    }
    chars.all(|c| c == '_' || c.is_ascii_alphanumeric())
}

/// RFC 1123 label, as Kubernetes requires for namespaces, pods and
/// container names.
pub fn validate_k8s_name(s: &str, what: &str) -> Result<(), String> {
    let ok = !s.is_empty()
        && s.len() <= 63
        && s.chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        && !s.starts_with('-')
        && !s.ends_with('-');
    if ok {
        Ok(())
    } else {
        Err(format!("invalid Kubernetes {what} name {s:?}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kube_command_without_env_is_the_argv() {
        assert_eq!(
            kube_command(&["adposix", "--json", "audit"], &[]).unwrap(),
            vec!["adposix", "--json", "audit"]
        );
    }

    #[test]
    fn kube_command_prefixes_env() {
        assert_eq!(
            kube_command(&["kinit", "alice@X"], &[("KRB5CCNAME", "MEMORY:adctl")]).unwrap(),
            vec!["env", "KRB5CCNAME=MEMORY:adctl", "kinit", "alice@X"]
        );
        // several variables keep their order; values may contain '=' and spaces
        assert_eq!(
            kube_command(
                &["python3", "-c", "print(1)"],
                &[("ADORG_CMD", "ou_create"), ("ADORG_DN", "OU=A B,DC=x")]
            )
            .unwrap(),
            vec![
                "env",
                "ADORG_CMD=ou_create",
                "ADORG_DN=OU=A B,DC=x",
                "python3",
                "-c",
                "print(1)"
            ]
        );
    }

    #[test]
    fn kube_command_rejects_bad_env_and_nul() {
        assert!(kube_command(&["x"], &[("1BAD", "v")]).is_err());
        assert!(kube_command(&["x"], &[("A-B", "v")]).is_err());
        assert!(kube_command(&["x"], &[("", "v")]).is_err());
        assert!(kube_command(&["x"], &[("OK", "line1\nline2")]).is_err());
        assert!(kube_command(&["x"], &[("OK", "v\0")]).is_err());
        assert!(kube_command(&["x\0"], &[]).is_err());
        assert!(kube_command(&[], &[]).is_err());
        assert!(kube_command(&["x"], &[("_OK_1", "a=b c")]).is_ok());
    }

    #[test]
    fn k8s_names() {
        assert!(validate_k8s_name("samba-ad", "namespace").is_ok());
        assert!(validate_k8s_name("samba-dc-dc1-0", "pod").is_ok());
        assert!(validate_k8s_name("Samba", "pod").is_err());
        assert!(validate_k8s_name("-x", "pod").is_err());
        assert!(validate_k8s_name("a_b", "pod").is_err());
        assert!(validate_k8s_name("", "pod").is_err());
        assert!(validate_k8s_name("dc1/..", "pod").is_err());
    }

    #[test]
    fn podman_backend_builds_podman_exec() {
        // The Podman implementation is the pre-existing argv builder: a
        // change here would change what the lab runs.
        let argv = cmd::podman_exec(
            "dc1",
            &["kinit", "a@R"],
            true,
            &[("KRB5CCNAME", "MEMORY:x")],
        );
        assert_eq!(
            argv,
            vec![
                "podman",
                "exec",
                "-i",
                "-e",
                "KRB5CCNAME=MEMORY:x",
                "dc1",
                "kinit",
                "a@R"
            ]
        );
        assert_eq!(Backend::Podman.describe("dc1"), "podman exec dc1");
        assert_eq!(Backend::Podman.kind(), BackendKind::Podman);
        assert_eq!(BackendKind::Kubernetes.as_str(), "kubernetes");
    }
}
