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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Group {
    pub name: String,
    pub gid: u64,
    pub members: Vec<String>,
    #[serde(default)]
    pub description: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Directory {
    pub users: Vec<User>,
    pub groups: Vec<Group>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateGroupRequest {
    pub name: String,
    #[serde(default)]
    pub description: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemberRequest {
    pub member: String,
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
}

fn default_port() -> u16 {
    22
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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AddWindowsRequest {
    /// NetBIOS computer name (1-15 chars; stored upper case).
    pub name: String,
    /// Relative OU, default `OU=Windows,OU=Computers`.
    #[serde(default)]
    pub ou: Option<String>,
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
}

impl JobKind {
    pub fn as_str(self) -> &'static str {
        match self {
            JobKind::PolicyPreview => "policy_preview",
            JobKind::PolicyApply => "policy_apply",
            JobKind::HostJoin => "host_join",
            JobKind::DcBackup => "dc_backup",
            JobKind::BackupVerify => "backup_verify",
        }
    }
    /// Only one Ansible run at a time: previews, applies and joins share a lane.
    pub fn lane(self) -> &'static str {
        match self {
            JobKind::PolicyPreview | JobKind::PolicyApply | JobKind::HostJoin => "ansible",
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
