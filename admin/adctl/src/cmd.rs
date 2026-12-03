//! External commands: always argv arrays, never a shell. Secrets go to stdin
//! only, are never logged, and never appear in error text. Every command that
//! runs is recorded (argv only) for the final summary.

use std::io::Write;
use std::process::{Command, Stdio};
use std::sync::Mutex;

use anyhow::{anyhow, bail, Context, Result};

static LOG: Mutex<Vec<String>> = Mutex::new(Vec::new());

#[derive(Debug, Clone)]
pub struct Output {
    pub code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
}

impl Output {
    pub fn success(&self) -> bool {
        self.code == Some(0)
    }
    pub fn message(&self) -> String {
        let s = self.stderr.trim();
        if s.is_empty() {
            self.stdout.trim().to_string()
        } else {
            s.to_string()
        }
    }
}

pub fn shell_quote(s: &str) -> String {
    if s.len() > 80 {
        // long arguments (embedded scripts) are abbreviated in the history
        let head: String = s.chars().take(60).collect();
        return format!("'{}…'", head.replace('\n', " ").replace('\'', "'\\''"));
    }
    if !s.is_empty()
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || "-_./:=@,+%".contains(c))
    {
        s.to_string()
    } else {
        format!("'{}'", s.replace('\'', "'\\''"))
    }
}

pub fn describe(argv: &[&str]) -> String {
    argv.iter()
        .map(|a| shell_quote(a))
        .collect::<Vec<_>>()
        .join(" ")
}

fn record(argv: &[&str], stdin: bool) {
    let mut s = describe(argv);
    if stdin {
        s.push_str("   # (secret on stdin)");
    }
    LOG.lock().unwrap_or_else(|p| p.into_inner()).push(s);
}

/// Everything that ran so far (argv only).
pub fn history() -> Vec<String> {
    LOG.lock().unwrap_or_else(|p| p.into_inner()).clone()
}

/// Run and capture. `stdin` (if any) is written then closed.
pub fn run(argv: &[&str], stdin: Option<&[u8]>) -> Result<Output> {
    run_env(argv, stdin, &[])
}

pub fn run_env(argv: &[&str], stdin: Option<&[u8]>, env: &[(&str, &str)]) -> Result<Output> {
    assert!(!argv.is_empty());
    record(argv, stdin.is_some());
    let mut cmd = Command::new(argv[0]);
    cmd.args(&argv[1..])
        .stdin(if stdin.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (k, v) in env {
        cmd.env(k, v);
    }
    let mut child = cmd
        .spawn()
        .with_context(|| format!("cannot start {}", argv[0]))?;
    if let Some(data) = stdin {
        if let Some(mut pipe) = child.stdin.take() {
            // The child may exit before reading everything; that is its problem.
            let _ = pipe.write_all(data);
            let _ = pipe.flush();
        }
    }
    let out = child
        .wait_with_output()
        .with_context(|| format!("waiting for {}", argv[0]))?;
    Ok(Output {
        code: out.status.code(),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    })
}

/// Run and fail with the command's stderr if the exit status is non-zero.
pub fn check(argv: &[&str], stdin: Option<&[u8]>) -> Result<Output> {
    let out = run(argv, stdin)?;
    if !out.success() {
        bail!(
            "{} failed (exit {}): {}",
            describe(&argv[..argv.len().min(3)]),
            out.code
                .map(|c| c.to_string())
                .unwrap_or_else(|| "signal".into()),
            out.message()
        );
    }
    Ok(out)
}

/// Run with the child's stdout/stderr going straight to ours (long builds,
/// provisioning). `stdin` is still a pipe (secret), closed after writing.
pub fn stream(argv: &[&str], stdin: Option<&[u8]>) -> Result<Option<i32>> {
    assert!(!argv.is_empty());
    record(argv, stdin.is_some());
    let mut child = Command::new(argv[0])
        .args(&argv[1..])
        .stdin(if stdin.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .spawn()
        .with_context(|| format!("cannot start {}", argv[0]))?;
    if let Some(data) = stdin {
        if let Some(mut pipe) = child.stdin.take() {
            let _ = pipe.write_all(data);
            let _ = pipe.flush();
        }
    }
    let status = child.wait()?;
    Ok(status.code())
}

pub fn stream_ok(argv: &[&str], stdin: Option<&[u8]>) -> Result<()> {
    match stream(argv, stdin)? {
        Some(0) => Ok(()),
        Some(c) => Err(anyhow!(
            "{} failed (exit {c})",
            describe(&argv[..argv.len().min(3)])
        )),
        None => Err(anyhow!("{} killed by a signal", argv[0])),
    }
}

pub fn which(name: &str) -> Option<std::path::PathBuf> {
    let path = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path).chain(
        ["/usr/local/sbin", "/usr/sbin", "/sbin", "/usr/local/bin"]
            .iter()
            .map(std::path::PathBuf::from),
    ) {
        let p = dir.join(name);
        if p.is_file() {
            return Some(p);
        }
    }
    None
}

/// systemctl helpers
pub fn systemctl(args: &[&str]) -> Result<Output> {
    let mut argv = vec!["systemctl"];
    argv.extend_from_slice(args);
    run(&argv, None)
}

pub fn unit_active(unit: &str) -> bool {
    systemctl(&["is-active", "--quiet", unit])
        .map(|o| o.success())
        .unwrap_or(false)
}

pub fn unit_enabled(unit: &str) -> bool {
    systemctl(&["is-enabled", "--quiet", unit])
        .map(|o| o.success())
        .unwrap_or(false)
}

pub fn podman_exec(container: &str, args: &[&str], stdin: Option<&[u8]>) -> Result<Output> {
    let mut argv = vec!["podman", "exec"];
    if stdin.is_some() {
        argv.push("-i");
    }
    argv.push(container);
    argv.extend_from_slice(args);
    run(&argv, stdin)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quoting() {
        assert_eq!(shell_quote("abc-1.2"), "abc-1.2");
        assert_eq!(shell_quote("a b"), "'a b'");
        assert_eq!(shell_quote("it's"), "'it'\\''s'");
        assert_eq!(describe(&["x", "a b"]), "x 'a b'");
    }

    #[test]
    fn stdin_is_not_in_history() {
        let out = run(&["cat"], Some(b"topsecret")).unwrap();
        assert_eq!(out.stdout, "topsecret");
        let h = history();
        assert!(h.iter().any(|l| l.starts_with("cat")));
        assert!(!h.iter().any(|l| l.contains("topsecret")));
    }
}
