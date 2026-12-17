//! The async runtime behind the UI, and a small handle for work whose result
//! the UI picks up on a later frame.

use std::future::Future;
use std::sync::{Arc, OnceLock};

use parking_lot::Mutex;

static RUNTIME: OnceLock<tokio::runtime::Runtime> = OnceLock::new();

pub fn rt() -> &'static tokio::runtime::Runtime {
    RUNTIME.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread().worker_threads(4).thread_name("vps-io").enable_all().build().expect("tokio runtime")
    })
}

/// The result of background work, picked up by polling once per frame.
pub struct Task<T> {
    slot: Arc<Mutex<Option<T>>>,
    handle: tokio::task::JoinHandle<()>,
}

impl<T: Send + 'static> Task<T> {
    pub fn spawn<F>(ctx: &egui::Context, future: F) -> Self
    where
        F: Future<Output = T> + Send + 'static,
    {
        let slot = Arc::new(Mutex::new(None));
        let out = slot.clone();
        let ctx = ctx.clone();
        let handle = rt().spawn(async move {
            let value = future.await;
            *out.lock() = Some(value);
            ctx.request_repaint();
        });
        Task { slot, handle }
    }

    /// Takes the result once it is there.
    pub fn poll(&self) -> Option<T> {
        self.slot.lock().take()
    }

    /// Stops the work; its result never arrives.
    pub fn abort(&self) {
        self.handle.abort();
    }
}

/// Polls an optional task; clears it when done and returns the value.
pub fn take<T: Send + 'static>(task: &mut Option<Task<T>>) -> Option<T> {
    let value = task.as_ref()?.poll()?;
    *task = None;
    Some(value)
}
