//! `adctl-core`: types and logic shared by the adctl server and GUI.
//!
//! Nothing in here talks to the network, to Podman or to the file system
//! (apart from pure parse/serialize helpers that take and return strings), so
//! the GUI can reuse the exact same validation and policy semantics.

pub mod dn;
pub mod gplink;
pub mod inventory;
pub mod login_messages;
pub mod osinfo;
pub mod permissions;
pub mod policy;
pub mod types;
pub mod validate;
pub mod windows_script;

pub use login_messages::LoginMessages;
pub use policy::{EffectivePolicy, PolicyFile};
pub use types::*;
