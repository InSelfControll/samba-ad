//! JSON types of the `/api/v1/*` interface, shared with the GUI.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::inventory::InventoryHost;
use crate::policy::{EffectivePolicy, PolicyFile};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    Admin,
    Viewer,
}

impl Role {
    pub fn can_write(self) -> bool {
        matches!(self, Role::Admin)
    }
    pub fn as_str(self) -> &'static str {
        match self {
            Role::Admin => "admin",
            Role::Viewer => "viewer",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoginRequest {
    pub username: String,
    pub password: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Me {
    pub username: String,
    pub role: Role,
    /// Send back as `X-CSRF-Token` on every state-changing request.
    pub csrf_token: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApiError {
    pub error: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Ok {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub messages: Vec<String>,
    #[serde(default)]
    pub changed: bool,
}

// ----------------------------------------------------------------- identity --

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct User {
    pub name: String,
    pub uid: u64,
    pub gid: u64,
    pub home: String,
    pub shell: String,
    pub enabled: bool,
    pub groups: Vec<String>,
    #[serde(default)]
    pub display_name: String,
    /// Container relative to the domain (`CN=Users`, `OU=Staff`).
    #[serde(default)]
    pub ou: String,
}

/// Security groups carry access (and a POSIX gid); distribution lists only
/// carry a mail address and can never be used in the access policy.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GroupKind {
    #[default]
    Security,
    Distribution,
}

impl GroupKind {
    pub fn label(self) -> &'static str {
        match self {
            GroupKind::Security => "security",
            GroupKind::Distribution => "distribution list",
        }
    }
    pub fn is_distribution(self) -> bool {
        matches!(self, GroupKind::Distribution)
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GroupScope {
    #[default]
    Global,
    Universal,
    DomainLocal,
}

impl GroupScope {
    pub fn as_str(self) -> &'static str {
        match self {
            GroupScope::Global => "global",
            GroupScope::Universal => "universal",
            GroupScope::DomainLocal => "domain_local",
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Group {
    pub name: String,
    /// POSIX gid; 0 for a distribution list (it has none).
    #[serde(default)]
    pub gid: u64,
    pub members: Vec<String>,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub kind: GroupKind,
    #[serde(default)]
    pub scope: GroupScope,
    /// `mail` attribute (required for distribution lists).
    #[serde(default)]
    pub mail: String,
    /// sAMAccountName of the `managedBy` object, if any.
    #[serde(default)]
    pub managed_by: String,
    #[serde(default)]
    pub ou: String,
    /// Mail contacts that are members (names of [`Contact`]s); only
    /// distribution lists can have them.
    #[serde(default)]
    pub contacts: Vec<String>,
}

/// A mail contact: an AD `contact` object with a mail address. It is not an
/// account (no password, no login, no uid) and exists so that an outside
/// address can be a member of a distribution list.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Contact {
    /// `cn`; unique among contacts and never equal to a user or group name.
    pub name: String,
    pub mail: String,
    #[serde(default)]
    pub display_name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub ou: String,
    /// Distribution lists the contact is a member of.
    #[serde(default)]
    pub lists: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CreateContactRequest {
    pub name: String,
    pub mail: String,
    #[serde(default)]
    pub display_name: String,
    #[serde(default)]
    pub description: String,
    /// Relative container, default `CN=Users`.
    #[serde(default)]
    pub ou: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Directory {
    pub users: Vec<User>,
    pub groups: Vec<Group>,
    #[serde(default)]
    pub contacts: Vec<Contact>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CreateUserRequest {
    pub name: String,
    pub password: String,
    #[serde(default)]
    pub given: String,
    #[serde(default)]
    pub surname: String,
    #[serde(default)]
    pub primary_group: Option<String>,
    #[serde(default)]
    pub home: Option<String>,
    #[serde(default)]
    pub shell: Option<String>,
    /// Container for the account (relative DN); default from the settings.
    #[serde(default)]
    pub ou: Option<String>,
    /// Create `OU=<new_ou>` below `ou` first and put the object there.
    #[serde(default)]
    pub new_ou: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SetPasswordRequest {
    pub password: String,
    #[serde(default)]
    pub must_change: bool,
}

/// Change the POSIX home directory and/or login shell of an existing user
/// (`adposix user ensure --home/--shell`). Unset fields are left alone.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct UpdateUserRequest {
    #[serde(default)]
    pub home: Option<String>,
    #[serde(default)]
    pub shell: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CreateGroupRequest {
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub kind: GroupKind,
    /// Distribution lists only: global (default) or universal.
    #[serde(default)]
    pub scope: GroupScope,
    /// Required for a distribution list.
    #[serde(default)]
    pub mail: Option<String>,
    /// User or group name that manages the list (`managedBy`).
    #[serde(default)]
    pub managed_by: Option<String>,
    #[serde(default)]
    pub ou: Option<String>,
    #[serde(default)]
    pub new_ou: Option<String>,
}

/// `POST /groups/{name}/convert`: security <-> distribution.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConvertGroupRequest {
    pub kind: GroupKind,
    /// Needed when converting to a distribution list without a mail address.
    #[serde(default)]
    pub mail: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemberRequest {
    pub member: String,
}

/// `POST /users/{name}/revoke-now`: apply a revocation on every Linux host
/// now instead of waiting for the SSSD cache window.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RevokeNowRequest {
    /// Groups whose cached membership lists are invalidated too (the group
    /// the user was removed from).
    #[serde(default)]
    pub groups: Vec<String>,
    /// Also end the user's running sessions and processes on every host.
    #[serde(default)]
    pub kill_sessions: bool,
    /// Must repeat the user name when `kill_sessions` is set.
    #[serde(default)]
    pub confirm: String,
}

// ------------------------------------------------------------------- policy --

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyView {
    pub path: String,
    pub policy: PolicyFile,
    pub inventory_groups: Vec<String>,
    pub hosts: Vec<HostPolicy>,
    /// Problems the file currently has (empty when valid).
    pub problems: Vec<String>,
    /// `login_messages.yml` next to the policy (read-only in the UI); `None`
    /// when the file is missing, with the reason in `login_messages_problem`.
    #[serde(default)]
    pub login_messages: Option<crate::login_messages::LoginMessages>,
    #[serde(default)]
    pub login_messages_path: String,
    #[serde(default)]
    pub login_messages_problem: Option<String>,
    /// SSSD `access_provider` the hosts are configured with (`sssd_access_provider`
    /// in the inventory's `group_vars/all`, role default `ad`): decides how the
    /// login groups reach sssd.conf (`ad_access_filter` of the groups' DNs, or
    /// `simple_allow_groups`).
    #[serde(default = "default_access_provider")]
    pub access_provider: String,
    /// The file does not exist: `login_messages` holds the role defaults.
    #[serde(default)]
    pub login_messages_defaults: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostPolicy {
    pub host: String,
    pub groups: Vec<String>,
    pub effective: std::result::Result<EffectivePolicy, String>,
}

// ------------------------------------------------------------------ servers --

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JoinState {
    /// `adcli testjoin` succeeded on the host.
    Joined,
    /// The probe ran on the host and the join is missing or broken.
    NotJoined,
    /// The host could not be reached (SSH/container failure).
    Unreachable,
    /// Not probed: no usable connection, or the probe itself failed.
    Unknown,
    /// Member of `samba_dcs`: `dc-health` passed (DCs are not clients).
    DcHealthy,
    /// Member of `samba_dcs`: `dc-health` failed or the container is down.
    DcUnhealthy,
}

impl JoinState {
    pub fn label(&self) -> &'static str {
        match self {
            JoinState::Joined => "joined",
            JoinState::NotJoined => "not joined",
            JoinState::Unreachable => "unreachable",
            JoinState::Unknown => "unknown",
            JoinState::DcHealthy => "DC healthy",
            JoinState::DcUnhealthy => "DC unhealthy",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostStatus {
    #[serde(flatten)]
    pub host: InventoryHost,
    pub join: JoinState,
    pub join_detail: String,
    /// How the state was determined, e.g. `ssh onboard@10.0.11.2:22`,
    /// `podman exec client1`, `dc-health dc1`, or `none`.
    #[serde(default)]
    pub probe: String,
    pub effective: std::result::Result<EffectivePolicy, String>,
    /// Last finished Ansible job touching this host, if any.
    pub last_job: Option<JobSummary>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AddHostRequest {
    pub name: String,
    pub group: String,
    /// Start the join/configure playbook right away (`--limit host`).
    #[serde(default = "default_true")]
    pub join: bool,
    /// OU for the computer account (`ad_computer_ou` host variable);
    /// default: the inventory's value.
    #[serde(default)]
    pub ou: Option<String>,
    #[serde(default)]
    pub new_ou: Option<String>,
}

fn default_true() -> bool {
    true
}

// --------------------------------------------------------- remote onboarding --

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SshAuth {
    /// One-time password: used once to install adctl's SSH key, kept in
    /// memory only until the flow ends.
    Password,
    /// adctl's own ed25519 key is already authorized on the target.
    Key,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OnboardRequest {
    /// Inventory name (becomes the AD computer name).
    pub name: String,
    /// Host name or IP to SSH to.
    pub address: String,
    #[serde(default = "default_port")]
    pub port: u16,
    pub user: String,
    pub auth: SshAuth,
    #[serde(default)]
    pub password: Option<String>,
    /// Inventory groups to add the host to (the first one carries the SSH vars).
    pub groups: Vec<String>,
    /// OU for the computer account (written as `ad_computer_ou`).
    #[serde(default)]
    pub ou: Option<String>,
    #[serde(default)]
    pub new_ou: Option<String>,
}

fn default_port() -> u16 {
    22
}

fn default_access_provider() -> String {
    "ad".to_string()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OnboardState {
    /// Host key scanned; admin must confirm the fingerprint.
    AwaitingConfirm,
    /// Key install, OS detection, bootstrap and preflight running.
    Preparing,
    /// Preflight passed; ready to add to the inventory and join.
    Ready,
    Failed,
    /// Playbook job started.
    Joining,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Check {
    pub name: String,
    pub ok: bool,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Onboarding {
    pub id: String,
    pub state: OnboardState,
    pub created_at: DateTime<Utc>,
    pub started_by: String,
    pub name: String,
    pub address: String,
    pub port: u16,
    pub user: String,
    pub auth: SshAuth,
    pub groups: Vec<String>,
    /// OU the computer account will be created in (empty = inventory default).
    #[serde(default)]
    pub ou: String,
    /// `ssh-keygen -l` lines for the scanned host keys.
    pub fingerprints: Vec<String>,
    pub host_key_pinned: bool,
    pub os: Option<crate::osinfo::OsInfo>,
    pub remote_hostname: String,
    pub python3: Option<bool>,
    /// SSH user is not root: Ansible will `become` with the one-time password.
    pub uses_sudo: bool,
    pub preflight: Vec<Check>,
    /// Human-readable progress (never contains secrets).
    pub log: Vec<String>,
    pub error: Option<String>,
    pub job: Option<JobSummary>,
}

// --------------------------------------------------------------------- DCs --

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DcStatus {
    pub name: String,
    pub healthy: bool,
    pub health_output: String,
    pub replication_ok: Option<bool>,
    pub replication_summary: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupInfo {
    pub file: String,
    pub size_bytes: u64,
    pub modified: DateTime<Utc>,
    pub age_seconds: i64,
    pub checksum_present: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DcOverview {
    pub dcs: Vec<DcStatus>,
    pub fsmo: Vec<(String, String)>,
    pub latest_backup: Option<BackupInfo>,
    pub backups: Vec<BackupInfo>,
    pub backup_dir: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PosixAudit {
    pub ok: bool,
    pub problems: Vec<String>,
    pub outside_range: Vec<String>,
    pub raw: String,
}

// ---------------------------------------------------------- Windows machines --

/// Where a Windows computer account stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WindowsStatus {
    /// Pre-staged by adctl; the machine has not joined yet (the one-time
    /// password is still the machine password).
    Pending,
    /// The machine joined: it changed the machine password and/or set its
    /// `dNSHostName` / `operatingSystem`.
    Joined,
    /// The pre-staged account was not used before its expiry; it is removed
    /// on the next refresh.
    Expired,
    /// A computer account adctl did not pre-stage (joined by other means).
    Unknown,
}

impl WindowsStatus {
    pub fn label(self) -> &'static str {
        match self {
            WindowsStatus::Pending => "pending",
            WindowsStatus::Joined => "joined",
            WindowsStatus::Expired => "expired",
            WindowsStatus::Unknown => "account only",
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AddWindowsRequest {
    /// NetBIOS computer name (1-15 chars; stored upper case).
    pub name: String,
    /// Relative OU, default `OU=Windows,OU=Computers`.
    #[serde(default)]
    pub ou: Option<String>,
    /// Create `OU=<new_ou>` below `ou` first (with the join delegation).
    #[serde(default)]
    pub new_ou: Option<String>,
    #[serde(default)]
    pub description: String,
    /// DCs (container names as in `GET /dcs`) whose IPs the script sets as
    /// DNS servers; empty = all.
    #[serde(default)]
    pub dns_dcs: Vec<String>,
}

/// One Windows computer account (AD is the source of truth; adctl adds the
/// pending/expiry bookkeeping for accounts it pre-staged).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WindowsMachine {
    /// NetBIOS name, upper case (sAMAccountName without the `$`).
    pub name: String,
    pub dn: String,
    pub ou: String,
    pub status: WindowsStatus,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub dns_host_name: String,
    #[serde(default)]
    pub operating_system: String,
    #[serde(default)]
    pub operating_system_version: String,
    pub pwd_last_set: Option<DateTime<Utc>>,
    pub last_logon: Option<DateTime<Utc>>,
    pub when_created: Option<DateTime<Utc>>,
    /// A records of `<name>.<domain>` in the AD DNS zone.
    #[serde(default)]
    pub dns_a: Vec<String>,
    pub enabled: bool,
    /// Pending pre-staging details (adctl bookkeeping).
    pub pending: Option<WindowsPending>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WindowsPending {
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub created_by: String,
    /// DC container names whose IPs the join script configures as DNS.
    pub dns_dcs: Vec<String>,
    /// The join script (with the one-time password) can still be downloaded
    /// once with the token in `script_token`.
    pub script_available: bool,
    /// Present only in the answer of the request that generated it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub script_token: Option<String>,
    /// Times the script has been downloaded (each download is audited).
    pub downloads: u32,
}

/// Answer of `POST /windows` and `/windows/{name}/regenerate`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WindowsCreated {
    pub machine: WindowsMachine,
    /// `GET /api/v1/windows/{name}/script/{token}` — works exactly once.
    pub script_url: String,
    /// PowerShell one-liner that downloads and runs the script (needs the
    /// admin's session; the browser does the download, so this is for the
    /// copy button next to it).
    pub one_liner: String,
}

/// `POST /windows/{name}/winrm/probe`: look at a WinRM listener before any
/// credential is sent.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct WinrmProbeRequest {
    /// IP address or host name of the Windows machine.
    pub address: String,
    /// Default 5986 (HTTPS) / 5985 (HTTP).
    #[serde(default)]
    pub port: Option<u16>,
    /// `false` = HTTP with NTLM/Kerberos message encryption (no certificate,
    /// server identity not verified). Default `true`.
    #[serde(default = "default_true")]
    pub https: bool,
}

/// Whether adctl has seen this listener's certificate before.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WinrmPin {
    /// HTTP: there is no certificate.
    None,
    /// First contact: confirm the fingerprint on the machine.
    New,
    /// Same certificate as the one confirmed earlier.
    Known,
    /// A DIFFERENT certificate than the one confirmed earlier.
    Changed,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WinrmProbe {
    pub address: String,
    pub port: u16,
    pub https: bool,
    /// SHA-256 of the listener certificate, 64 hex digits (empty for HTTP).
    #[serde(default)]
    pub fingerprint: String,
    /// The same, as `AA:BB:…` for comparing with the machine.
    #[serde(default)]
    pub fingerprint_display: String,
    #[serde(default)]
    pub subject: String,
    #[serde(default)]
    pub not_after: String,
    pub pin: WinrmPin,
    /// PowerShell that prints the same fingerprint on the machine.
    #[serde(default)]
    pub verify_command: String,
}

/// `POST /windows/{name}/winrm/join`: run the generated join script on the
/// machine over WinRM. The password is used for this one job and never stored
/// or logged.
#[derive(Clone, Default, Serialize, Deserialize)]
pub struct WinrmJoinRequest {
    pub address: String,
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default = "default_true")]
    pub https: bool,
    /// A local administrator of the machine (`Administrator`, `.\\admin`).
    pub username: String,
    pub password: String,
    /// The fingerprint the administrator confirmed (required for HTTPS).
    #[serde(default)]
    pub fingerprint: String,
}

impl std::fmt::Debug for WinrmJoinRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WinrmJoinRequest")
            .field("address", &self.address)
            .field("port", &self.port)
            .field("https", &self.https)
            .field("username", &self.username)
            .field("password", &"<redacted>")
            .field("fingerprint", &self.fingerprint)
            .finish()
    }
}

/// DC name → IP, for the join script and the UI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DcAddress {
    pub name: String,
    pub fqdn: String,
    pub ip: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WindowsOverview {
    pub machines: Vec<WindowsMachine>,
    pub dcs: Vec<DcAddress>,
    pub domain: String,
    /// NetBIOS domain name as the DC reports it.
    #[serde(default)]
    pub netbios: String,
    pub default_ou: String,
    #[serde(default)]
    pub notes: Vec<String>,
}

// ------------------------------------------------------------------ backups --

/// How the last run of the backup script ended (`<backup dir>/last-run.json`,
/// written by `samba-dc-backup`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BackupRun {
    #[serde(default)]
    pub started: String,
    #[serde(default)]
    pub finished: String,
    /// `ok` or `failed`
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub bundle: String,
    #[serde(default)]
    pub size_bytes: u64,
    /// `copied to <target>`, `local only (no off-host target configured)`,
    /// or `failed: …`
    #[serde(default)]
    pub offhost: String,
    #[serde(default)]
    pub error: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BackupTimer {
    pub installed: bool,
    pub enabled: bool,
    pub active: bool,
    #[serde(default)]
    pub next_run: String,
    #[serde(default)]
    pub on_calendar: String,
}

/// Everything the Backups settings page shows.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BackupSettings {
    /// `GPG_RECIPIENT` set and the public key present in the keyring.
    pub configured: bool,
    pub env_file: String,
    pub gnupg_home: String,
    #[serde(default)]
    pub recipient: String,
    /// User id of the recipient key, when the key is in the keyring.
    #[serde(default)]
    pub recipient_uid: String,
    #[serde(default)]
    pub offhost_target: String,
    pub keep_local: u32,
    /// `HH:MM` of the daily timer (from `OnCalendar`).
    #[serde(default)]
    pub schedule_time: String,
    pub schedule_enabled: bool,
    pub timer: BackupTimer,
    pub last_run: Option<BackupRun>,
    pub backup_dir: String,
    pub latest_backup: Option<BackupInfo>,
    pub backups: Vec<BackupInfo>,
    /// adctl's SSH public key, to authorize on the off-host target.
    #[serde(default)]
    pub ssh_public_key: String,
    /// Non-empty when the schedule, key and retention are not edited here
    /// but come from an external definition (the Kubernetes backup CronJob
    /// manifest): what manages them. The page then shows status only.
    #[serde(default)]
    pub managed_by: String,
    /// Things the admin should act on (`Backups are not copied off-host`, …).
    #[serde(default)]
    pub warnings: Vec<String>,
    /// Backups are supported on this installation (an env file and a backup
    /// command exist); false in setups without the backup script.
    pub supported: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GenerateKeyRequest {
    pub passphrase: String,
    pub passphrase_confirm: String,
}

/// Answer of `POST /backups/key/generate`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeyGenerated {
    pub fingerprint: String,
    pub uid: String,
    /// `GET /api/v1/backups/key/{token}` — the armored private key, once.
    pub download_url: String,
    pub download_token: String,
    pub expires_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImportKeyRequest {
    /// Armored OpenPGP public key block.
    pub public_key: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeyImported {
    pub fingerprint: String,
    pub uid: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct UpdateBackupSettingsRequest {
    /// `[user@]host:/path`; empty = local only.
    #[serde(default)]
    pub offhost_target: String,
    pub keep_local: u32,
    /// `HH:MM`
    #[serde(default)]
    pub schedule_time: String,
    pub schedule_enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TestConnectionResult {
    pub ok: bool,
    pub target: String,
    pub detail: String,
    /// Host key fingerprints pinned on first use by this test (empty when the
    /// host was already known).
    #[serde(default)]
    pub pinned_fingerprints: Vec<String>,
}

// -------------------------------------------------------------------- jobs --

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JobStatus {
    Running,
    Succeeded,
    Failed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JobKind {
    PolicyPreview,
    PolicyApply,
    HostJoin,
    DcBackup,
    /// Checksum + encryption check of the newest bundle (`sha256sum -c`,
    /// `gpg --list-packets`): the bundle is intact and encrypted to the
    /// configured recipient. Not a restore test.
    BackupVerify,
    /// "Revoke now": invalidate the SSSD caches for one user (and groups)
    /// on every Linux host, optionally ending the user's sessions.
    RevokeNow,
    /// Join a Windows machine over WinRM (the generated join script, run
    /// remotely).
    WindowsJoin,
}

impl JobKind {
    pub fn as_str(self) -> &'static str {
        match self {
            JobKind::PolicyPreview => "policy_preview",
            JobKind::PolicyApply => "policy_apply",
            JobKind::HostJoin => "host_join",
            JobKind::DcBackup => "dc_backup",
            JobKind::BackupVerify => "backup_verify",
            JobKind::RevokeNow => "revoke_now",
            JobKind::WindowsJoin => "windows_join",
        }
    }
    /// Only one Ansible run at a time: previews, applies and joins share a lane.
    pub fn lane(self) -> &'static str {
        match self {
            JobKind::PolicyPreview
            | JobKind::PolicyApply
            | JobKind::HostJoin
            | JobKind::RevokeNow => "ansible",
            JobKind::WindowsJoin => "windows",
            JobKind::DcBackup | JobKind::BackupVerify => "backup",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JobSummary {
    pub id: String,
    pub kind: JobKind,
    pub title: String,
    pub started_by: String,
    pub started_at: DateTime<Utc>,
    pub finished_at: Option<DateTime<Utc>>,
    pub status: JobStatus,
    pub exit_code: Option<i32>,
    /// Target of the job (host name, policy file, DC), for filtering.
    #[serde(default)]
    pub target: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JobDetail {
    #[serde(flatten)]
    pub summary: JobSummary,
    pub output: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JobStarted {
    pub job: JobSummary,
}

// ------------------------------------------------------------------- audit --

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEntry {
    pub ts: DateTime<Utc>,
    pub user: String,
    pub ip: String,
    pub action: String,
    pub target: String,
    pub result: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub detail: String,
}

// ------------------------------------------------------------- permissions --

/// How much sudo a group gets on at least one host.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SudoLevel {
    /// No sudo rule names the group.
    None,
    /// Only specific commands.
    Limited,
    /// A rule with `commands: [ALL]`.
    Full,
}

impl SudoLevel {
    pub fn label(self) -> &'static str {
        match self {
            SudoLevel::None => "no",
            SudoLevel::Limited => "limited",
            SudoLevel::Full => "full",
        }
    }
}

/// What a group is to the directory: a known user, another POSIX group, or
/// something adctl cannot resolve (an object without POSIX attributes).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MemberKind {
    User,
    Group,
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemberRef {
    pub name: String,
    pub kind: MemberKind,
}

/// One `login_groups` entry naming the group: the inventory group it is
/// attached to and the hosts that resolves to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoginGrant {
    pub inventory_group: String,
    /// `linux_clients` (or `all`): every managed host, not one host group.
    pub all_clients: bool,
    pub hosts: Vec<String>,
    /// `access_policy.<inventory_group>.login_groups`
    pub source: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SudoGrant {
    pub inventory_group: String,
    pub runas: String,
    pub nopasswd: bool,
    pub commands: Vec<String>,
    /// `commands` contains `ALL`.
    pub full: bool,
    pub hosts: Vec<String>,
    /// `access_policy.<inventory_group>.sudo[<index>]`
    pub source: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectoryGrant {
    pub inventory_group: String,
    pub path: String,
    pub owner: String,
    /// Owning group of the directory (may be this group or another).
    pub group: String,
    pub mode: String,
    /// This group is the owning group (rights come from `mode`).
    pub owning_group: bool,
    /// ACL permissions granted to this group, if an ACL entry names it.
    pub acl_perms: Option<String>,
    /// The ACL entries are also applied as default ACL (inherited by new files).
    pub default_acl: bool,
    /// `rw` / `ro` / `none`, derived from the ACL entry or the owning mode.
    pub access: String,
    pub hosts: Vec<String>,
    /// `access_policy.<inventory_group>.directories[<index>]` (plus `.acl[<i>]`)
    pub source: String,
}

/// Everything one AD group grants on Linux hosts, computed from the policy
/// and the inventory (`adctl_core::permissions::compute`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupPermissions {
    pub name: String,
    /// `None` when the group is referenced by the policy but missing in AD.
    pub gid: Option<u64>,
    pub in_ad: bool,
    pub description: String,
    pub members: Vec<MemberRef>,
    /// Members that are themselves POSIX groups.
    pub nested_groups: Vec<String>,
    /// Groups this group is a member of.
    pub member_of: Vec<String>,
    /// Named anywhere in `access_policy.yml`.
    pub referenced_in_policy: bool,
    pub login: Vec<LoginGrant>,
    pub sudo: Vec<SudoGrant>,
    pub directories: Vec<DirectoryGrant>,
    /// adctl role when this is the admin or viewer group.
    pub role: Option<Role>,
    /// Union of every host the group may log in to.
    pub login_hosts: Vec<String>,
    pub sudo_level: SudoLevel,
    /// Exact `access_policy.yml` keys to edit, deduplicated, in file order.
    pub sources: Vec<String>,
    /// Per-group remarks (missing in AD, grants nothing, …).
    pub notes: Vec<String>,
    /// The group is a distribution list: it must not appear in the policy.
    #[serde(default)]
    pub distribution_list: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PermissionsReport {
    pub policy_path: String,
    pub admin_group: String,
    pub viewer_group: String,
    pub groups: Vec<GroupPermissions>,
    /// Remarks that apply to the whole report.
    pub notes: Vec<String>,
}

// ------------------------------------------------------------- organization --

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContainerKind {
    /// `organizationalUnit`
    Ou,
    /// Built-in container (`CN=Users`, `CN=Computers`, …).
    Container,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObjectCounts {
    pub users: u32,
    pub groups: u32,
    pub computers: u32,
    pub ous: u32,
    /// Anything else directly inside (contacts, printers, …).
    pub other: u32,
}

impl ObjectCounts {
    pub fn total(&self) -> u32 {
        self.users + self.groups + self.computers + self.ous + self.other
    }
}

/// A GPO link as shown on an OU.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GpoLinkView {
    /// `{GUID}`
    pub gpo: String,
    /// Display name; the GUID again when the GPO object is gone.
    pub name: String,
    pub enforced: bool,
    pub disabled: bool,
    /// The linked GPO object no longer exists.
    #[serde(default)]
    pub missing: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrgUnit {
    /// DN relative to the domain (`OU=Linux,OU=Computers`).
    pub rel: String,
    pub name: String,
    pub kind: ContainerKind,
    #[serde(default)]
    pub description: String,
    /// System container or critical object: never renamed, moved or deleted.
    pub system: bool,
    /// "Protect object from accidental deletion" is set.
    pub protected: bool,
    pub counts: ObjectCounts,
    #[serde(default)]
    pub gp_links: Vec<GpoLinkView>,
    #[serde(default)]
    pub block_inheritance: bool,
    /// Accounts holding the create-computer (join) delegation on this OU.
    #[serde(default)]
    pub join_delegations: Vec<String>,
    /// Team slug when this OU was created by the team wizard.
    #[serde(default)]
    pub team: Option<String>,
    /// sAMAccountName of `managedBy`, if set.
    #[serde(default)]
    pub managed_by: String,
    /// Objects may be created in / moved into this container.
    pub usable: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GpoInfo {
    /// `{GUID}`
    pub guid: String,
    pub name: String,
    pub dn: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ObjectKind {
    User,
    Group,
    Computer,
}

impl ObjectKind {
    pub fn as_str(self) -> &'static str {
        match self {
            ObjectKind::User => "user",
            ObjectKind::Group => "group",
            ObjectKind::Computer => "computer",
        }
    }
}

/// An object directly inside a container.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrgObject {
    /// sAMAccountName (computers without the trailing `$`).
    pub name: String,
    pub kind: ObjectKind,
    /// Container relative to the domain.
    pub ou: String,
    #[serde(default)]
    pub description: String,
    /// Built-in / critical object: adctl will not move it.
    #[serde(default)]
    pub system: bool,
}

/// Where new objects go when nothing is chosen (adctl settings).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OuDefaults {
    pub users: String,
    pub groups: String,
    pub linux: String,
    pub windows: String,
    pub teams: String,
    pub mail_domain: String,
    pub linux_join_account: String,
    pub windows_join_account: String,
}

/// `GET /api/v1/ous`
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Organization {
    pub base_dn: String,
    pub domain: String,
    /// Flat list; build the tree with `adctl_core::dn::build_tree`.
    pub ous: Vec<OrgUnit>,
    pub objects: Vec<OrgObject>,
    pub gpos: Vec<GpoInfo>,
    /// GPO links on the domain root itself.
    #[serde(default)]
    pub domain_links: Vec<GpoLinkView>,
    pub defaults: OuDefaults,
}

impl Organization {
    pub fn ou(&self, rel: &str) -> Option<&OrgUnit> {
        self.ous
            .iter()
            .find(|o| crate::dn::same_rel_dn(&o.rel, rel))
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CreateOuRequest {
    pub name: String,
    /// Parent container (relative DN); empty = domain root.
    #[serde(default)]
    pub parent: String,
    #[serde(default)]
    pub description: String,
    /// Apply the Linux join delegation (`svc-linux-join` may create computer
    /// accounts here).
    #[serde(default)]
    pub delegate_linux_join: bool,
    #[serde(default)]
    pub delegate_windows_join: bool,
}

/// `PATCH /api/v1/ous?ou=…`: any combination of rename, re-parent,
/// description.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct UpdateOuRequest {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub parent: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
}

/// Answer of the OU mutations: where the OU is now.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OuResult {
    pub rel: String,
    pub changed: bool,
    #[serde(default)]
    pub messages: Vec<String>,
}

/// `PUT /hosts/groups/{group}/computer_ou`; both empty = inherit again.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ComputerOuRequest {
    #[serde(default)]
    pub ou: Option<String>,
    #[serde(default)]
    pub new_ou: Option<String>,
}

/// `PUT /hosts/{name}/computer_ou`: the host's own `ad_computer_ou`; both
/// `ou` and `new_ou` empty = inherit from the group / inventory default again.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HostComputerOuRequest {
    #[serde(default)]
    pub ou: Option<String>,
    #[serde(default)]
    pub new_ou: Option<String>,
    /// Also move the existing computer object to that OU now. Without it the
    /// value only matters for a (re)join.
    #[serde(default)]
    pub move_now: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DelegateOuRequest {
    /// `linux` or `windows`
    pub purpose: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MoveObjectsRequest {
    pub kind: ObjectKind,
    pub names: Vec<String>,
    /// Target container (relative DN).
    pub target: String,
    #[serde(default)]
    pub new_ou: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GpoLinkRequest {
    /// `{GUID}` of an existing GPO.
    pub gpo: String,
    #[serde(default)]
    pub enforced: bool,
    #[serde(default)]
    pub disabled: bool,
}

// -------------------------------------------------------------------- teams --

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Team {
    pub slug: String,
    /// Display name = name of the team OU.
    pub name: String,
    pub ou: String,
    #[serde(default)]
    pub description: String,
    /// `team-<slug>`; `None` when the group is missing.
    pub group: Option<Group>,
    /// `dl-<slug>` distribution list, if the team has one.
    pub list: Option<Group>,
    #[serde(default)]
    pub manager: String,
    /// Everything directly inside the team OU.
    pub contents: Vec<OrgObject>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CreateTeamRequest {
    /// Display name (becomes the OU name).
    pub name: String,
    /// Default: derived from the name.
    #[serde(default)]
    pub slug: Option<String>,
    /// Parent OU; default `OU=Teams` (created if missing).
    #[serde(default)]
    pub parent: Option<String>,
    #[serde(default)]
    pub description: String,
    /// Also create the distribution list `dl-<slug>` with `<slug>@<mail domain>`.
    #[serde(default)]
    pub create_list: bool,
    #[serde(default)]
    pub manager: Option<String>,
    #[serde(default)]
    pub members: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RemoveTeamRequest {
    /// Remove the remaining members from the team's groups first.
    #[serde(default)]
    pub remove_members: bool,
    /// Move every other object in the team OU here before deleting it.
    #[serde(default)]
    pub move_contents_to: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TeamsView {
    pub teams: Vec<Team>,
    pub default_parent: String,
    pub mail_domain: String,
}
