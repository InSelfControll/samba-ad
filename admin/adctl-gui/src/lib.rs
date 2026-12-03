//! `adctl-gui` library half: the `/api/v1` client with certificate pinning,
//! an SSE parser for job output, a background worker that runs futures on a
//! tokio runtime and hands results back to the UI thread, and the editable
//! model of the access policy. Nothing in here depends on egui, so the client
//! can be driven from tests and scripts.

pub mod client;
pub mod pin;
pub mod policy_edit;
pub mod sse;
pub mod worker;

pub use client::{Client, Error, Result};
pub use pin::{Fingerprint, PinStore};
