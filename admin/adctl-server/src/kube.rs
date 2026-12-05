//! Kubernetes API client for the Kubernetes backend: `pods/exec` into the DC
//! pods (websocket, stdin/stdout/stderr, exit status), plus the few read
//! calls the Backups page needs (the backup CronJob, its Jobs and their pod
//! logs). The credentials come from `kube::Config::infer()`: the pod's
//! ServiceAccount token when running in a cluster, `$KUBECONFIG` otherwise.
//!
//! The RBAC this needs is in `k8s/admin/rbac.yaml`: `pods/exec` + `pods` get
//! on the named DC pods, and read access to the backup CronJob/Jobs/pod logs.

use std::time::Duration;

use futures::{AsyncBufReadExt as _, StreamExt as _};
use k8s_openapi::api::batch::v1::{CronJob, Job};
use k8s_openapi::api::core::v1::Pod;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::Status;
use kube::api::{Api, AttachParams, ListParams, LogParams, PostParams};
use kube::{Client, Config};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::cmd::{CmdError, Output};

pub struct Kube {
    client: Client,
    pub namespace: String,
    pub container: String,
}

/// What the API reported when the exec'd process ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExecEnd {
    /// Clean end with this exit code (0 = success).
    Exit(i32),
    /// The process could not be run or the status is unusable; the text is
    /// the API server's explanation.
    Failed(String),
}

/// Map the `Status` object sent on the error channel of a pods/exec session
/// (kubelet → API server → us) to an exit code.
///
/// * `status: Success` → exit 0
/// * `status: Failure, reason: NonZeroExitCode` with a cause `ExitCode: N` → N
/// * anything else (`InternalError`: command not found, container not running,
///   …) → [`ExecEnd::Failed`] with the message
/// * no status at all (connection dropped) → `Failed`
pub fn exec_end(status: Option<&Status>) -> ExecEnd {
    let Some(st) = status else {
        return ExecEnd::Failed("no exit status from the API server (connection closed)".into());
    };
    match st.status.as_deref() {
        Some("Success") => ExecEnd::Exit(0),
        Some("Failure") if st.reason.as_deref() == Some("NonZeroExitCode") => {
            let code = st
                .details
                .as_ref()
                .and_then(|d| d.causes.as_ref())
                .and_then(|causes| {
                    causes
                        .iter()
                        .find(|c| c.reason.as_deref() == Some("ExitCode"))
                        .and_then(|c| c.message.as_deref())
                        .and_then(|m| m.trim().parse::<i32>().ok())
                });
            match code {
                Some(c) => ExecEnd::Exit(c),
                None => ExecEnd::Failed(
                    st.message
                        .clone()
                        .unwrap_or_else(|| "non-zero exit code (unparsable)".into()),
                ),
            }
        }
        _ => ExecEnd::Failed(
            st.message
                .clone()
                .or_else(|| st.reason.clone())
                .unwrap_or_else(|| "exec failed".into()),
        ),
    }
}

/// One line for an API error, without the hyper/tower noise.
pub fn describe_error(e: &kube::Error) -> String {
    match e {
        kube::Error::Api(resp) => format!("{} ({})", resp.message, resp.code),
        other => other.to_string(),
    }
}

impl Kube {
    pub async fn connect(namespace: &str, container: &str) -> Result<Self, String> {
        let cfg = Config::infer()
            .await
            .map_err(|e| format!("kubernetes client configuration: {e}"))?;
        let client = Client::try_from(cfg).map_err(|e| format!("kubernetes client: {e}"))?;
        Ok(Self {
            client,
            namespace: namespace.to_string(),
            container: container.to_string(),
        })
    }

    pub fn pods(&self) -> Api<Pod> {
        Api::namespaced(self.client.clone(), &self.namespace)
    }
    pub fn jobs(&self) -> Api<Job> {
        Api::namespaced(self.client.clone(), &self.namespace)
    }
    pub fn cronjobs(&self) -> Api<CronJob> {
        Api::namespaced(self.client.clone(), &self.namespace)
    }

    /// Run `command` in the DC container of `pod`; `stdin` is written and
    /// closed. Equivalent of `kubectl exec -i -c <container> <pod> -- command`.
    pub async fn exec(
        &self,
        pod: &str,
        command: Vec<String>,
        stdin: Option<&[u8]>,
        timeout: Duration,
    ) -> Result<Output, CmdError> {
        let name = command.first().cloned().unwrap_or_default();
        let ap = AttachParams::default()
            .container(&self.container)
            .stdin(stdin.is_some())
            .stdout(true)
            .stderr(true)
            .tty(false);
        let attach = tokio::time::timeout(timeout, self.pods().exec(pod, command, &ap)).await;
        let mut proc = match attach {
            Ok(Ok(p)) => p,
            Ok(Err(e)) => {
                return Err(CmdError::Backend(
                    format!("{pod}: {name}"),
                    describe_error(&e),
                ))
            }
            Err(_) => return Err(CmdError::Timeout(format!("exec {name} in {pod}"), timeout)),
        };
        let status = proc.take_status();
        let writer = proc.stdin();
        let mut out_r = proc.stdout();
        let mut err_r = proc.stderr();
        let input = stdin.map(|b| b.to_vec());
        let io = async {
            let write = async {
                if let (Some(mut w), Some(data)) = (writer, input) {
                    // EPIPE-equivalent: the command may exit before reading
                    let _ = w.write_all(&data).await;
                    let _ = w.shutdown().await;
                }
            };
            let read_out = async {
                let mut s = Vec::new();
                if let Some(r) = out_r.as_mut() {
                    let _ = r.read_to_end(&mut s).await;
                }
                s
            };
            let read_err = async {
                let mut s = Vec::new();
                if let Some(r) = err_r.as_mut() {
                    let _ = r.read_to_end(&mut s).await;
                }
                s
            };
            let (_, stdout, stderr) = tokio::join!(write, read_out, read_err);
            let st = match status {
                Some(fut) => fut.await,
                None => None,
            };
            (stdout, stderr, st)
        };
        let (stdout, stderr, st) = match tokio::time::timeout(timeout, io).await {
            Ok(v) => v,
            Err(_) => {
                proc.abort();
                return Err(CmdError::Timeout(format!("exec {name} in {pod}"), timeout));
            }
        };
        let _ = proc.join().await;
        let mut stderr = String::from_utf8_lossy(&stderr).into_owned();
        let code = match exec_end(st.as_ref()) {
            ExecEnd::Exit(c) => Some(c),
            ExecEnd::Failed(msg) => {
                if !stderr.is_empty() && !stderr.ends_with('\n') {
                    stderr.push('\n');
                }
                stderr.push_str(&msg);
                None
            }
        };
        Ok(Output {
            code,
            stdout: String::from_utf8_lossy(&stdout).into_owned(),
            stderr,
        })
    }

    pub async fn get_cronjob(&self, name: &str) -> Result<CronJob, String> {
        self.cronjobs()
            .get(name)
            .await
            .map_err(|e| format!("CronJob {}/{name}: {}", self.namespace, describe_error(&e)))
    }

    pub async fn list_jobs(&self) -> Result<Vec<Job>, String> {
        self.jobs()
            .list(&ListParams::default())
            .await
            .map(|l| l.items)
            .map_err(|e| format!("Jobs in {}: {}", self.namespace, describe_error(&e)))
    }

    pub async fn get_job(&self, name: &str) -> Result<Job, String> {
        self.jobs()
            .get(name)
            .await
            .map_err(|e| format!("Job {}/{name}: {}", self.namespace, describe_error(&e)))
    }

    pub async fn create_job(&self, job: &Job) -> Result<Job, String> {
        self.jobs()
            .create(&PostParams::default(), job)
            .await
            .map_err(|e| format!("create Job in {}: {}", self.namespace, describe_error(&e)))
    }

    /// Pods of a Job (`batch.kubernetes.io/job-name` label).
    pub async fn job_pods(&self, job: &str) -> Result<Vec<Pod>, String> {
        let lp = ListParams::default().labels(&format!("batch.kubernetes.io/job-name={job}"));
        self.pods()
            .list(&lp)
            .await
            .map(|l| l.items)
            .map_err(|e| format!("pods of Job {job}: {}", describe_error(&e)))
    }

    /// Whole log of a finished pod (first container).
    pub async fn pod_log(&self, pod: &str) -> Result<String, String> {
        self.pods()
            .logs(pod, &LogParams::default())
            .await
            .map_err(|e| format!("log of {pod}: {}", describe_error(&e)))
    }

    /// Follow a pod's log, sending each line to `tx` until the stream ends.
    pub async fn follow_log(
        &self,
        pod: &str,
        tx: &tokio::sync::mpsc::Sender<String>,
    ) -> Result<(), String> {
        let lp = LogParams {
            follow: true,
            ..LogParams::default()
        };
        let stream = self
            .pods()
            .log_stream(pod, &lp)
            .await
            .map_err(|e| format!("log of {pod}: {}", describe_error(&e)))?;
        let mut lines = stream.lines();
        while let Some(Ok(l)) = lines.next().await {
            if tx.send(l).await.is_err() {
                break;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn status(json: &str) -> Status {
        serde_json::from_str(json).unwrap()
    }

    #[test]
    fn success_is_exit_zero() {
        let st = status(r#"{"metadata":{},"status":"Success"}"#);
        assert_eq!(exec_end(Some(&st)), ExecEnd::Exit(0));
    }

    #[test]
    fn non_zero_exit_code_is_parsed() {
        // exactly what the API server sent for `sh -c 'exit 3'` on the pilot cluster
        let st = status(
            r#"{"metadata":{},"status":"Failure","message":"command terminated with non-zero exit code: command terminated with exit code 3","reason":"NonZeroExitCode","details":{"causes":[{"reason":"ExitCode","message":"3"}]}}"#,
        );
        assert_eq!(exec_end(Some(&st)), ExecEnd::Exit(3));
        let st = status(
            r#"{"metadata":{},"status":"Failure","reason":"NonZeroExitCode","details":{"causes":[{"reason":"ExitCode","message":"66"}]}}"#,
        );
        assert_eq!(exec_end(Some(&st)), ExecEnd::Exit(66));
    }

    #[test]
    fn internal_errors_are_failures_with_the_message() {
        // command not found in the container (API server answer on the pilot cluster)
        let st = status(
            r#"{"metadata":{},"status":"Failure","code":500,"reason":"InternalError","message":"Internal error occurred: error executing command in container: failed to exec in container: exec: \"/nonexistent\": stat /nonexistent: no such file or directory","details":{"causes":[{"message":"..."}]}}"#,
        );
        match exec_end(Some(&st)) {
            ExecEnd::Failed(m) => assert!(m.contains("no such file or directory"), "{m}"),
            other => panic!("{other:?}"),
        }
        // NonZeroExitCode without a parsable cause
        let st = status(
            r#"{"metadata":{},"status":"Failure","reason":"NonZeroExitCode","message":"weird"}"#,
        );
        assert_eq!(exec_end(Some(&st)), ExecEnd::Failed("weird".into()));
        // no status at all
        assert!(matches!(exec_end(None), ExecEnd::Failed(m) if m.contains("connection closed")));
    }
}
