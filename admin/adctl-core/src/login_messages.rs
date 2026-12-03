//! `login_messages.yml`: the text shown on a user's terminal when SSH refuses
//! a login because of the AD account state (docs/linux-clients.md#login-messages).
//!
//! The file is a plain Ansible variable next to `access_policy.yml`, not part
//! of the access policy, so it has its own small model. The checks mirror the
//! asserts in `ansible/roles/sssd_client/tasks/main.yml`: one line of 1-200
//! printable characters per message, because `sssd.conf` is an INI file and
//! `pam_echo` prints the file verbatim.

use serde::{Deserialize, Serialize};

use crate::validate::ValidationError;

pub type Result<T> = std::result::Result<T, ValidationError>;

/// Defaults of the `sssd_client` role (`sssd_login_messages_defaults`).
pub const DEFAULT_DISABLED: &str = "Your account is disabled. Contact IT.";
pub const DEFAULT_EXPIRED: &str = "Your account has expired. Contact IT.";
pub const DEFAULT_REFUSED: &str = "Login refused. Contact IT.";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LoginMessages {
    /// Shown by pam_echo when pam_sss denies a disabled (or locked-out) account.
    #[serde(default = "default_disabled")]
    pub disabled: String,
    /// SSSD `pam_account_expired_message` (AD `accountExpires` in the past).
    #[serde(default = "default_expired")]
    pub expired: String,
    /// The KDC reports a disabled account before the password is checked, so
    /// `disabled` is also shown to someone who does not know the password.
    /// `false` shows `refused` instead.
    #[serde(default = "default_true")]
    pub reveal_before_password: bool,
    #[serde(default = "default_refused")]
    pub refused: String,
}

fn default_disabled() -> String {
    DEFAULT_DISABLED.to_string()
}
fn default_expired() -> String {
    DEFAULT_EXPIRED.to_string()
}
fn default_refused() -> String {
    DEFAULT_REFUSED.to_string()
}
fn default_true() -> bool {
    true
}

impl Default for LoginMessages {
    fn default() -> Self {
        Self {
            disabled: default_disabled(),
            expired: default_expired(),
            reveal_before_password: true,
            refused: default_refused(),
        }
    }
}

/// The whole file: `login_messages: {...}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoginMessagesFile {
    pub login_messages: LoginMessages,
}

fn check_text(what: &str, s: &str) -> Result<()> {
    if s.trim().is_empty() {
        return Err(ValidationError(format!("login_messages.{what}: empty")));
    }
    if s.chars().count() > 200 {
        return Err(ValidationError(format!(
            "login_messages.{what}: longer than 200 characters"
        )));
    }
    if s.chars().any(|c| c.is_control()) {
        return Err(ValidationError(format!(
            "login_messages.{what}: must be one line of printable text"
        )));
    }
    Ok(())
}

impl LoginMessages {
    /// Parse `login_messages.yml`. Missing keys take the role defaults, unknown
    /// keys are an error (as in the role).
    pub fn parse(text: &str) -> Result<Self> {
        let f: LoginMessagesFile = serde_yaml::from_str(text)
            .map_err(|e| ValidationError(format!("login_messages.yml: {e}")))?;
        f.login_messages.validate()?;
        Ok(f.login_messages)
    }

    pub fn validate(&self) -> Result<()> {
        check_text("disabled", &self.disabled)?;
        check_text("expired", &self.expired)?;
        check_text("refused", &self.refused)
    }

    /// The text actually installed for a disabled account.
    pub fn disabled_effective(&self) -> &str {
        if self.reveal_before_password {
            &self.disabled
        } else {
            &self.refused
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const EXAMPLE: &str =
        include_str!("../../../ansible/inventories/example/group_vars/all/login_messages.yml");

    #[test]
    fn parses_example_file() {
        let m = LoginMessages::parse(EXAMPLE).unwrap();
        assert_eq!(m.disabled, DEFAULT_DISABLED);
        assert_eq!(m.expired, DEFAULT_EXPIRED);
        assert_eq!(m.refused, DEFAULT_REFUSED);
        assert!(m.reveal_before_password);
        assert_eq!(m.disabled_effective(), DEFAULT_DISABLED);
    }

    #[test]
    fn defaults_and_generic_text() {
        let m = LoginMessages::parse("login_messages:\n  reveal_before_password: false\n").unwrap();
        assert_eq!(m.disabled_effective(), DEFAULT_REFUSED);
        assert_eq!(m.expired, LoginMessages::default().expired);
    }

    #[test]
    fn rejects_bad_files() {
        for (yaml, expect) in [
            ("login_messages:\n  bogus: 1\n", "unknown field"),
            ("login_messages:\n  disabled: \"a\\nb\"\n", "one line"),
            ("login_messages:\n  expired: \"  \"\n", "empty"),
            (
                "login_messages:\n  reveal_before_password: maybe\n",
                "login_messages.yml",
            ),
        ] {
            let e = LoginMessages::parse(yaml).unwrap_err();
            assert!(e.0.contains(expect), "{yaml} -> {e}");
        }
        let long = format!("login_messages:\n  refused: \"{}\"\n", "x".repeat(201));
        assert!(LoginMessages::parse(&long).unwrap_err().0.contains("200"));
    }
}
