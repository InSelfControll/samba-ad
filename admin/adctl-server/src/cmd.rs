//! Running external commands. Always argv arrays, never a shell. Secrets are
//! passed on stdin only and are never part of the returned error text.

use std::process::Stdio;
use std::time::Duration;

use tokio::io::AsyncWriteExt;
use tokio::process::Command;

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
    /// stderr if present, otherwise stdout: for error messages.
    pub fn message(&self) -> String {
        let s = self.stderr.trim();
        if s.is_empty() {
            self.stdout.trim().to_string()
        } else {
            s.to_string()
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum CmdError {
    #[error("failed to start {0}: {1}")]
    Spawn(String, std::io::Error),
    #[error("{0} timed out after {1:?}")]
    Timeout(String, Duration),
    #[error("i/o error talking to {0}: {1}")]
    Io(String, std::io::Error),
    /// The execution backend (Kubernetes API) refused or could not run the
    /// command: pod not found, container not running, RBAC, network.
    #[error("{0}: {1}")]
    Backend(String, String),
}

fn describe(argv: &[String]) -> String {
    argv.first().cloned().unwrap_or_default()
}

/// Run `argv` with optional stdin, capturing output. `stdin` is written and
/// then closed; its contents never appear in logs.
pub async fn run(
    argv: &[String],
    stdin: Option<&[u8]>,
    timeout: Duration,
) -> Result<Output, CmdError> {
    run_env(argv, stdin, timeout, &[]).await
}

/// Like [`run`], with extra environment variables for the child.
pub async fn run_env(
    argv: &[String],
    stdin: Option<&[u8]>,
    timeout: Duration,
    env: &[(&str, &str)],
) -> Result<Output, CmdError> {
    assert!(!argv.is_empty(), "empty argv");
    let name = describe(argv);
    let mut cmd = Command::new(&argv[0]);
    for (k, v) in env {
        cmd.env(k, v);
    }
    cmd.args(&argv[1..])
        .stdin(if stdin.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    let mut child = cmd.spawn().map_err(|e| CmdError::Spawn(name.clone(), e))?;
    if let Some(data) = stdin {
        if let Some(mut pipe) = child.stdin.take() {
            // ignore EPIPE: the command may legitimately exit before reading
            let _ = pipe.write_all(data).await;
            let _ = pipe.shutdown().await;
        }
    }
    match tokio::time::timeout(timeout, child.wait_with_output()).await {
        Ok(Ok(out)) => Ok(Output {
            code: out.status.code(),
            stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        }),
        Ok(Err(e)) => Err(CmdError::Io(name, e)),
        Err(_) => Err(CmdError::Timeout(name, timeout)),
    }
}

/// `podman exec [-i] [-e K=V]... <container> <args...>`
pub fn podman_exec(
    container: &str,
    args: &[&str],
    interactive: bool,
    env: &[(&str, &str)],
) -> Vec<String> {
    let mut v = vec!["podman".to_string(), "exec".to_string()];
    if interactive {
        v.push("-i".into());
    }
    for (k, val) in env {
        v.push("-e".into());
        v.push(format!("{k}={val}"));
    }
    v.push(container.to_string());
    v.extend(args.iter().map(|s| s.to_string()));
    v
}
