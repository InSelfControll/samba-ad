//! Background execution for the UI thread.
//!
//! The GUI never blocks: every network call is a future spawned on a small
//! tokio runtime. Results come back as messages through a channel that the
//! UI drains once per frame; after each message the worker calls the wake
//! callback (`egui::Context::request_repaint`) so the frame is drawn promptly.

use std::future::Future;
use std::sync::mpsc;
use std::sync::Arc;

use tokio::runtime::{Handle, Runtime};

type Wake = Arc<dyn Fn() + Send + Sync>;

/// Hands messages from background tasks to the UI. Clone freely.
pub struct Emitter<M> {
    tx: mpsc::Sender<M>,
    wake: Wake,
}

impl<M> Clone for Emitter<M> {
    fn clone(&self) -> Self {
        Emitter {
            tx: self.tx.clone(),
            wake: self.wake.clone(),
        }
    }
}

impl<M> Emitter<M> {
    pub fn send(&self, msg: M) {
        if self.tx.send(msg).is_ok() {
            (self.wake)();
        }
    }
}

pub struct Worker<M> {
    rt: Runtime,
    tx: mpsc::Sender<M>,
    rx: mpsc::Receiver<M>,
    wake: Wake,
}

impl<M: Send + 'static> Worker<M> {
    /// `wake` is called (from any thread) after a message was queued.
    pub fn new(wake: impl Fn() + Send + Sync + 'static) -> std::io::Result<Self> {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .thread_name("adctl-gui-net")
            .enable_all()
            .build()?;
        let (tx, rx) = mpsc::channel();
        Ok(Worker {
            rt,
            tx,
            rx,
            wake: Arc::new(wake),
        })
    }

    pub fn emitter(&self) -> Emitter<M> {
        Emitter {
            tx: self.tx.clone(),
            wake: self.wake.clone(),
        }
    }

    pub fn handle(&self) -> Handle {
        self.rt.handle().clone()
    }

    /// Runs `fut` in the background; its output is delivered as a message.
    pub fn spawn<F>(&self, fut: F)
    where
        F: Future<Output = M> + Send + 'static,
    {
        let em = self.emitter();
        self.rt.spawn(async move {
            let msg = fut.await;
            em.send(msg);
        });
    }

    /// Runs a task that emits any number of messages itself (streams).
    pub fn spawn_streaming<F, Fut>(&self, f: F)
    where
        F: FnOnce(Emitter<M>) -> Fut + Send + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        let em = self.emitter();
        self.rt.spawn(f(em));
    }

    /// Everything that arrived since the last call (never blocks).
    pub fn drain(&self) -> Vec<M> {
        let mut out = Vec::new();
        while let Ok(m) = self.rx.try_recv() {
            out.push(m);
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::{Duration, Instant};

    #[test]
    fn delivers_results_and_wakes() {
        let wakes = Arc::new(AtomicUsize::new(0));
        let w = wakes.clone();
        let worker: Worker<u32> = Worker::new(move || {
            w.fetch_add(1, Ordering::SeqCst);
        })
        .unwrap();
        worker.spawn(async { 7 });
        worker.spawn_streaming(|em| async move {
            em.send(1);
            em.send(2);
        });
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut got = Vec::new();
        while got.len() < 3 && Instant::now() < deadline {
            got.extend(worker.drain());
            std::thread::sleep(Duration::from_millis(5));
        }
        got.sort();
        assert_eq!(got, vec![1, 2, 7]);
        assert_eq!(wakes.load(Ordering::SeqCst), 3);
    }
}
