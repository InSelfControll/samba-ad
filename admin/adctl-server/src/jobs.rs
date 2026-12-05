//! Background jobs (Ansible runs, backups) with live output.
//!
//! One job per lane at a time (`JobKind::lane`). Output lines are kept in
//! memory, broadcast to SSE subscribers, and appended to
//! `<state>/jobs/<id>.log`; finished summaries are appended to
//! `<state>/jobs/history.jsonl` so the history survives restarts.

use std::collections::HashMap;
use std::io::Write;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::{Arc, Mutex};

use chrono::Utc;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::Command;
use tokio::sync::broadcast;

use adctl_core::{JobDetail, JobKind, JobStatus, JobSummary};

use crate::errors::AppError;

const MAX_LINES: usize = 50_000;
const HISTORY_KEEP: usize = 200;

/// One unit of work inside a job. Commands run in order; the job fails at the
/// first non-zero exit.
#[derive(Debug, Clone)]
pub enum Step {
    Command {
        label: String,
        argv: Vec<String>,
        cwd: Option<PathBuf>,
        env: Vec<(String, String)>,
    },
    /// Lines written to the job log as they are (results of work done before
    /// the job started).
    Note(Vec<String>),
    /// A command that reads `stdin`. The bytes are written to the child and
    /// never logged or stored; this is how secrets reach a helper.
    CommandStdin {
        label: String,
        argv: Vec<String>,
        env: Vec<(String, String)>,
        stdin: Vec<u8>,
    },
    /// `git commit` a single path if (and only if) it changed.
    GitCommitIfChanged {
        repo: PathBuf,
        path: PathBuf,
        message: String,
        author_name: String,
        author_email: String,
    },
    /// Work done in-process (API calls rather than a child process), e.g. a
    /// Kubernetes Job created and followed through the API server. The
    /// closure gets a channel for its output lines and returns
    /// `(exit code, success)` like a command.
    Dynamic { label: String, run: DynRun },
}

pub type DynFuture = futures::future::BoxFuture<'static, (Option<i32>, bool)>;

/// A cloneable, debuggable boxed async step body.
#[derive(Clone)]
pub struct DynRun(pub Arc<dyn Fn(tokio::sync::mpsc::Sender<String>) -> DynFuture + Send + Sync>);

impl std::fmt::Debug for DynRun {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("DynRun(..)")
    }
}

#[derive(Debug, Clone)]
pub enum Event {
    Line(String),
    Done(JobStatus),
}

pub struct Job {
    pub summary: Mutex<JobSummary>,
    pub lines: Mutex<Vec<String>>,
    pub tx: broadcast::Sender<Event>,
}

impl Job {
    fn push(&self, line: String, log: &mut Option<std::fs::File>) {
        if let Some(f) = log {
            let _ = writeln!(f, "{line}");
        }
        {
            let mut lines = self.lines.lock().unwrap_or_else(|p| p.into_inner());
            if lines.len() < MAX_LINES {
                lines.push(line.clone());
            } else if lines.len() == MAX_LINES {
                lines.push("... output truncated ...".into());
            }
        }
        let _ = self.tx.send(Event::Line(line));
    }

    pub fn detail(&self) -> JobDetail {
        JobDetail {
            summary: self
                .summary
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .clone(),
            output: self.lines.lock().unwrap_or_else(|p| p.into_inner()).clone(),
        }
    }

    /// Snapshot of the output so far plus a subscription for what follows,
    /// taken atomically so no line is missed or duplicated.
    pub fn subscribe(&self) -> (Vec<String>, Option<broadcast::Receiver<Event>>, JobStatus) {
        let lines = self.lines.lock().unwrap_or_else(|p| p.into_inner());
        let status = self
            .summary
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .status;
        let rx = if status == JobStatus::Running {
            Some(self.tx.subscribe())
        } else {
            None
        };
        (lines.clone(), rx, status)
    }
}

pub struct JobRunner {
    dir: PathBuf,
    jobs: Mutex<Vec<Arc<Job>>>,
    running: Mutex<HashMap<&'static str, String>>,
    history: Mutex<Vec<JobSummary>>,
}

impl JobRunner {
    pub fn new(dir: PathBuf) -> std::io::Result<Self> {
        std::fs::create_dir_all(&dir)?;
        let history = std::fs::read_to_string(dir.join("history.jsonl"))
            .map(|t| {
                t.lines()
                    .filter_map(|l| serde_json::from_str(l).ok())
                    .collect::<Vec<JobSummary>>()
            })
            .unwrap_or_default();
        Ok(Self {
            dir,
            jobs: Mutex::new(Vec::new()),
            running: Mutex::new(HashMap::new()),
            history: Mutex::new(history),
        })
    }

    pub fn get(&self, id: &str) -> Option<Arc<Job>> {
        self.jobs
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .iter()
            .find(|j| j.summary.lock().unwrap_or_else(|p| p.into_inner()).id == id)
            .cloned()
    }

    /// Persisted summary of a job from a previous server run.
    pub fn historic(&self, id: &str) -> Option<JobDetail> {
        let summary = self
            .history
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .iter()
            .find(|s| s.id == id)
            .cloned()?;
        let output = std::fs::read_to_string(self.dir.join(format!("{id}.log")))
            .map(|t| t.lines().map(str::to_string).collect())
            .unwrap_or_default();
        Some(JobDetail { summary, output })
    }

    /// All jobs, newest first: in-memory ones, then persisted history.
    pub fn list(&self) -> Vec<JobSummary> {
        let mut out: Vec<JobSummary> = self
            .jobs
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .iter()
            .map(|j| j.summary.lock().unwrap_or_else(|p| p.into_inner()).clone())
            .collect();
        let ids: std::collections::HashSet<String> = out.iter().map(|s| s.id.clone()).collect();
        out.extend(
            self.history
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .iter()
                .filter(|s| !ids.contains(&s.id))
                .cloned(),
        );
        out.sort_by_key(|b| std::cmp::Reverse(b.started_at));
        out
    }

    pub fn last_for_target(&self, kinds: &[JobKind], target: &str) -> Option<JobSummary> {
        self.list().into_iter().find(|s| {
            kinds.contains(&s.kind) && s.target == target && s.status != JobStatus::Running
        })
    }

    /// Start a job. Fails with 409 if the lane is busy.
    pub fn start(
        self: &Arc<Self>,
        kind: JobKind,
        title: String,
        started_by: &str,
        target: &str,
        steps: Vec<Step>,
        cleanup_dir: Option<PathBuf>,
    ) -> Result<JobSummary, AppError> {
        let id = format!(
            "{}-{}",
            Utc::now().format("%Y%m%dT%H%M%SZ"),
            crate::auth::random_hex(3)
        );
        {
            let mut running = self.running.lock().unwrap_or_else(|p| p.into_inner());
            if let Some(other) = running.get(kind.lane()) {
                return Err(AppError::Conflict(format!(
                    "another {} job ({other}) is still running",
                    kind.lane()
                )));
            }
            running.insert(kind.lane(), id.clone());
        }
        let summary = JobSummary {
            id: id.clone(),
            kind,
            title,
            started_by: started_by.to_string(),
            started_at: Utc::now(),
            finished_at: None,
            status: JobStatus::Running,
            exit_code: None,
            target: target.to_string(),
        };
        let (tx, _) = broadcast::channel(4096);
        let job = Arc::new(Job {
            summary: Mutex::new(summary.clone()),
            lines: Mutex::new(Vec::new()),
            tx,
        });
        {
            let mut jobs = self.jobs.lock().unwrap_or_else(|p| p.into_inner());
            jobs.push(job.clone());
            if jobs.len() > HISTORY_KEEP {
                jobs.remove(0);
            }
        }
        let runner = Arc::clone(self);
        tokio::spawn(async move {
            runner.run(job, steps).await;
            if let Some(dir) = cleanup_dir {
                // one-time secrets (become password file) live here
                let _ = std::fs::remove_dir_all(dir);
            }
        });
        Ok(summary)
    }

    async fn run(self: Arc<Self>, job: Arc<Job>, steps: Vec<Step>) {
        let id = job
            .summary
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .id
            .clone();
        let mut log = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.dir.join(format!("{id}.log")))
            .ok();
        let mut status = JobStatus::Succeeded;
        let mut exit_code = Some(0);
        for step in steps {
            let (code, ok) = match step {
                Step::Command {
                    label,
                    argv,
                    cwd,
                    env,
                } => {
                    job.push(format!("$ {label}"), &mut log);
                    run_command(&job, &argv, cwd.as_deref(), &env, None, &mut log).await
                }
                Step::Note(lines) => {
                    for l in lines {
                        job.push(l, &mut log);
                    }
                    (Some(0), true)
                }
                Step::CommandStdin {
                    label,
                    argv,
                    env,
                    mut stdin,
                } => {
                    job.push(format!("$ {label}"), &mut log);
                    let r = run_command(&job, &argv, None, &env, Some(&stdin), &mut log).await;
                    stdin.iter_mut().for_each(|b| *b = 0);
                    r
                }
                Step::Dynamic { label, run } => {
                    job.push(format!("$ {label}"), &mut log);
                    let (tx, mut rx) = tokio::sync::mpsc::channel::<String>(256);
                    let fut = (run.0)(tx);
                    let handle = tokio::spawn(fut);
                    while let Some(line) = rx.recv().await {
                        job.push(line, &mut log);
                    }
                    match handle.await {
                        Ok(r) => r,
                        Err(e) => {
                            job.push(format!("step aborted: {e}"), &mut log);
                            (None, false)
                        }
                    }
                }
                Step::GitCommitIfChanged {
                    repo,
                    path,
                    message,
                    author_name,
                    author_email,
                } => {
                    let rel = path
                        .strip_prefix(&repo)
                        .unwrap_or(&path)
                        .to_string_lossy()
                        .into_owned();
                    let diff = vec![
                        "git".into(),
                        "diff".into(),
                        "--quiet".into(),
                        "HEAD".into(),
                        "--".into(),
                        rel.clone(),
                    ];
                    job.push(format!("$ git diff --quiet HEAD -- {rel}"), &mut log);
                    let (dcode, _) =
                        run_command(&job, &diff, Some(&repo), &[], None, &mut log).await;
                    if dcode == Some(0) {
                        job.push("nothing to commit (file unchanged)".into(), &mut log);
                        (Some(0), true)
                    } else {
                        let argv = vec![
                            "git".into(),
                            "-c".into(),
                            format!("user.name={author_name}"),
                            "-c".into(),
                            format!("user.email={author_email}"),
                            "commit".into(),
                            "-q".into(),
                            "-m".into(),
                            message,
                            "--".into(),
                            rel.clone(),
                        ];
                        job.push(format!("$ git commit -- {rel}"), &mut log);
                        let r = run_command(&job, &argv, Some(&repo), &[], None, &mut log).await;
                        if r.1 {
                            let show =
                                vec!["git".into(), "log".into(), "-1".into(), "--oneline".into()];
                            run_command(&job, &show, Some(&repo), &[], None, &mut log).await;
                        }
                        r
                    }
                }
            };
            if !ok {
                status = JobStatus::Failed;
                exit_code = code;
                break;
            }
        }
        job.push(
            format!(
                "== job {} ({})",
                if status == JobStatus::Succeeded {
                    "succeeded"
                } else {
                    "failed"
                },
                exit_code
                    .map(|c| format!("exit {c}"))
                    .unwrap_or_else(|| "killed".into())
            ),
            &mut log,
        );
        let summary = {
            let mut s = job.summary.lock().unwrap_or_else(|p| p.into_inner());
            s.status = status;
            s.exit_code = exit_code;
            s.finished_at = Some(Utc::now());
            s.clone()
        };
        {
            let mut running = self.running.lock().unwrap_or_else(|p| p.into_inner());
            if running.get(summary.kind.lane()) == Some(&summary.id) {
                running.remove(summary.kind.lane());
            }
        }
        self.persist(summary);
        let _ = job.tx.send(Event::Done(status));
    }

    fn persist(&self, summary: JobSummary) {
        if let Ok(line) = serde_json::to_string(&summary) {
            let res = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(self.dir.join("history.jsonl"))
                .and_then(|mut f| writeln!(f, "{line}"));
            if let Err(e) = res {
                tracing::error!("job history write: {e}");
            }
        }
        let mut h = self.history.lock().unwrap_or_else(|p| p.into_inner());
        h.push(summary);
        if h.len() > HISTORY_KEEP {
            let drop = h.len() - HISTORY_KEEP;
            h.drain(0..drop);
        }
    }
}

/// Spawn one command, streaming stdout and stderr line by line into the job.
async fn run_command(
    job: &Arc<Job>,
    argv: &[String],
    cwd: Option<&std::path::Path>,
    env: &[(String, String)],
    stdin: Option<&[u8]>,
    log: &mut Option<std::fs::File>,
) -> (Option<i32>, bool) {
    let mut cmd = Command::new(&argv[0]);
    cmd.args(&argv[1..])
        .stdin(if stdin.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .env("PYTHONUNBUFFERED", "1")
        .env("ANSIBLE_FORCE_COLOR", "0")
        .env("ANSIBLE_NOCOLOR", "1")
        .kill_on_drop(true);
    if let Some(d) = cwd {
        cmd.current_dir(d);
    }
    for (k, v) in env {
        cmd.env(k, v);
    }
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            job.push(format!("failed to start {}: {e}", argv[0]), log);
            return (None, false);
        }
    };
    if let (Some(data), Some(mut pipe)) = (stdin, child.stdin.take()) {
        use tokio::io::AsyncWriteExt;
        // the child may exit before reading everything: EPIPE is not an error here
        let _ = pipe.write_all(data).await;
        let _ = pipe.shutdown().await;
    }
    let (tx, mut rx) = tokio::sync::mpsc::channel::<String>(256);
    if let Some(out) = child.stdout.take() {
        let tx = tx.clone();
        tokio::spawn(async move {
            let mut lines = BufReader::new(out).lines();
            while let Ok(Some(l)) = lines.next_line().await {
                if tx.send(l).await.is_err() {
                    break;
                }
            }
        });
    }
    if let Some(err) = child.stderr.take() {
        let tx = tx.clone();
        tokio::spawn(async move {
            let mut lines = BufReader::new(err).lines();
            while let Ok(Some(l)) = lines.next_line().await {
                if tx.send(l).await.is_err() {
                    break;
                }
            }
        });
    }
    drop(tx);
    while let Some(line) = rx.recv().await {
        job.push(line, log);
    }
    match child.wait().await {
        Ok(status) => (status.code(), status.success()),
        Err(e) => {
            job.push(format!("wait failed: {e}"), log);
            (None, false)
        }
    }
}
