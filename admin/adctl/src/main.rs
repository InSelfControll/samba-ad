//! adctl: one binary that installs and operates the Samba AD stack on a
//! rootful Podman host, and serves the web admin (`adctl serve`).

mod ansible_env;
mod answers;
mod assets;
mod backup_setup;
mod cmd;
mod fsutil;
mod install;
mod layout;
mod preflight;
mod render;
mod secrets;
mod seed;
mod status;
mod ui;
mod uninstall;
mod webapp;

use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context, Result};
use clap::{Args, Parser, Subcommand};

use crate::answers::{Answers, NetworkDriver};

#[derive(Parser)]
#[command(name = "adctl", version, about = "Samba AD stack installer and operator CLI", long_about = None)]
struct Cli {
    #[command(subcommand)]
    cmd: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Install the DC (and, for the first DC, the adctl web admin) on this host.
    Install(InstallArgs),
    /// Show what is installed and whether the DC and web admin are healthy.
    Status {
        #[arg(long)]
        answers_file: Option<PathBuf>,
    },
    /// Remove units, web admin, venv and repository. AD data is KEPT unless --purge-data.
    Uninstall {
        /// Also delete the AD data directory, /etc/samba-dc and /etc/adctl.
        #[arg(long)]
        purge_data: bool,
        /// Non-interactive confirmation for --purge-data: the realm, typed exactly.
        #[arg(long, value_name = "REALM")]
        confirm_realm: Option<String>,
        #[arg(long)]
        answers_file: Option<PathBuf>,
    },
    /// Run the adctl web admin (adctl-server). Configured by ADCTL_* variables
    /// or its own flags (`adctl serve --help`).
    Serve {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Print an example answers file (TOML) for `install --answers-file`.
    AnswersExample,
    /// Render the Quadlet units and env files for the given answers (dry run, nothing installed).
    Render(AnswerArgs),
}

#[derive(Args, Default)]
struct AnswerArgs {
    /// TOML answers file (see `adctl answers-example`). Flags override it.
    #[arg(long)]
    answers_file: Option<PathBuf>,
    #[arg(long)]
    realm: Option<String>,
    #[arg(long)]
    netbios: Option<String>,
    #[arg(long)]
    dc_hostname: Option<String>,
    #[arg(long)]
    dc_ip: Option<String>,
    #[arg(long)]
    parent_iface: Option<String>,
    #[arg(long)]
    lan_subnet: Option<String>,
    #[arg(long)]
    lan_gateway: Option<String>,
    /// Repeatable.
    #[arg(long = "dns-forwarder")]
    dns_forwarders: Vec<String>,
    #[arg(long)]
    data_root: Option<PathBuf>,
    /// POSIX ID range MIN-MAX for uid and gid (default 200000-299999).
    #[arg(long)]
    id_range: Option<String>,
    /// IP:port for the web admin (HTTPS).
    #[arg(long)]
    web_bind: Option<String>,
    /// First web administrator account (created, member of linux-identity-admins).
    #[arg(long)]
    admin_user: Option<String>,
    /// Existing DC for --join.
    #[arg(long)]
    join_server: Option<String>,
    /// Other DC IPs (resolvers after this DC). Repeatable.
    #[arg(long = "other-dc-ip")]
    other_dc_ips: Vec<String>,
    /// Use a prebuilt image referenced by digest instead of building.
    #[arg(long)]
    image: Option<String>,
    /// bridge is for isolated test hosts only.
    #[arg(long, value_enum)]
    network_driver: Option<NetworkDriver>,
    #[arg(long)]
    skip_time_check: bool,
    #[arg(long)]
    no_package_install: bool,
    /// Generate the backup key pair now (private key written to
    /// --backup-private-key-out, passphrase asked or --backup-passphrase-file).
    #[arg(long)]
    backup_generate_key: bool,
    /// Armored OpenPGP public key file to encrypt backups to.
    #[arg(long, value_name = "FILE")]
    backup_public_key_file: Option<PathBuf>,
    /// Where the generated private key is written (default /root/adctl-backup-key-<domain>.asc).
    #[arg(long, value_name = "FILE")]
    backup_private_key_out: Option<PathBuf>,
    /// Off-host copy target for backups: [user@]host:/path (rsync over SSH).
    #[arg(long)]
    backup_offhost_target: Option<String>,
    /// Local bundles to keep.
    #[arg(long)]
    backup_keep_local: Option<u32>,
}

#[derive(Args)]
struct InstallArgs {
    #[command(flatten)]
    answers: AnswerArgs,
    /// Join an existing domain as an additional DC (needs --join-server).
    #[arg(long)]
    join: bool,
    /// Only the DC: no Ansible venv and no web admin (default with --join).
    #[arg(long)]
    dc_only: bool,
    /// Read passwords from stdin: line 1 = domain Administrator, line 2 = first
    /// web administrator (when a new account is created).
    #[arg(long)]
    password_stdin: bool,
    /// 0600 file holding the domain Administrator password.
    #[arg(long, value_name = "FILE")]
    admin_password_file: Option<PathBuf>,
    /// 0600 file holding the first web administrator's initial password.
    #[arg(long, value_name = "FILE")]
    user_password_file: Option<PathBuf>,
    /// 0600 file holding the passphrase for a generated backup key
    /// (--backup-generate-key); with --password-stdin it is line 3.
    #[arg(long, value_name = "FILE")]
    backup_passphrase_file: Option<PathBuf>,
    /// Seconds to wait for dc-health after starting the DC.
    #[arg(long, default_value_t = 300)]
    health_timeout: u64,
    /// Do not ask anything; fail if an answer is missing.
    #[arg(long)]
    non_interactive: bool,
}

impl AnswerArgs {
    /// answers file (or the saved one) + flag overrides.
    fn resolve(&self, allow_saved: bool) -> Result<Answers> {
        let mut a = match &self.answers_file {
            Some(p) => Answers::load(p)?,
            None if allow_saved && layout::answers_file().exists() => {
                let a = Answers::load(&layout::answers_file())?;
                println!(
                    "using saved answers from {}",
                    layout::answers_file().display()
                );
                a
            }
            None => Answers::default(),
        };
        macro_rules! set {
            ($($f:ident),*) => { $( if let Some(v) = &self.$f { a.$f = v.clone(); } )* };
        }
        set!(
            realm,
            netbios,
            dc_hostname,
            dc_ip,
            parent_iface,
            lan_subnet,
            lan_gateway,
            web_bind,
            admin_user,
            data_root
        );
        if !self.dns_forwarders.is_empty() {
            a.dns_forwarders = self.dns_forwarders.clone();
        }
        if !self.other_dc_ips.is_empty() {
            a.other_dc_ips = self.other_dc_ips.clone();
        }
        if let Some(r) = &self.id_range {
            a.uid_range = r.clone();
            a.gid_range = None;
        }
        if let Some(j) = &self.join_server {
            a.join_server = Some(j.clone());
        }
        if let Some(i) = &self.image {
            a.image = Some(i.clone());
        }
        if let Some(d) = self.network_driver {
            a.network_driver = d;
        }
        a.skip_time_check |= self.skip_time_check;
        a.no_package_install |= self.no_package_install;
        a.backup_generate_key |= self.backup_generate_key;
        if let Some(f) = &self.backup_public_key_file {
            a.backup_public_key_file = Some(f.clone());
        }
        if let Some(f) = &self.backup_private_key_out {
            a.backup_private_key_out = Some(f.clone());
        }
        if let Some(t) = &self.backup_offhost_target {
            a.backup_offhost_target = t.clone();
        }
        if let Some(k) = self.backup_keep_local {
            a.backup_keep_local = k;
        }
        a.realm = a.realm.trim().to_ascii_uppercase();
        a.netbios = a.netbios.trim().to_ascii_uppercase();
        Ok(a)
    }
}

fn main() {
    let cli = Cli::parse();
    let code = match run(cli) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("\nadctl: error: {e:#}");
            2
        }
    };
    std::process::exit(code);
}

fn run(cli: Cli) -> Result<i32> {
    match cli.cmd {
        Command::Install(args) => {
            let mut a = args.answers.resolve(true)?;
            let join = args.join
                || a.join_server
                    .as_deref()
                    .map(|s| !s.is_empty())
                    .unwrap_or(false)
                    && args.join;
            if !args.non_interactive {
                a.complete_interactively(join)?;
            }
            a.validate(join).context("invalid answers")?;
            let secrets = secrets::Secrets::new(secrets::Sources {
                stdin: args.password_stdin,
                admin_password_file: args.admin_password_file.clone(),
                user_password_file: args.user_password_file.clone(),
                backup_passphrase_file: args.backup_passphrase_file.clone(),
            })?;
            let opts = install::Options {
                join,
                dc_only: args.dc_only || join,
                health_timeout: Duration::from_secs(args.health_timeout),
            };
            install::run(&a, &secrets, &opts)?;
            Ok(0)
        }
        Command::Status { answers_file } => {
            let a = answers_file.map(|p| Answers::load(&p)).transpose()?;
            status::run(a.as_ref())
        }
        Command::Uninstall {
            purge_data,
            confirm_realm,
            answers_file,
        } => {
            if !preflight::is_root() {
                anyhow::bail!("adctl uninstall must run as root");
            }
            let a = match answers_file {
                Some(p) => Some(Answers::load(&p)?),
                None if layout::answers_file().exists() => {
                    Some(Answers::load(&layout::answers_file())?)
                }
                None => None,
            };
            uninstall::run(a.as_ref(), purge_data, confirm_realm.as_deref())?;
            Ok(0)
        }
        Command::Serve { args } => {
            let mut argv = vec!["adctl-server".to_string()];
            argv.extend(args);
            let config = adctl_server::Config::parse_from(argv);
            let rt = tokio::runtime::Runtime::new()?;
            rt.block_on(adctl_server::serve(config))
                .map_err(|e| anyhow::anyhow!("{e}"))?;
            Ok(0)
        }
        Command::AnswersExample => {
            print!("{}", toml::to_string_pretty(&Answers::example())?);
            Ok(0)
        }
        Command::Render(args) => {
            let a = args.resolve(false)?;
            let join = a
                .join_server
                .as_deref()
                .map(|s| !s.is_empty())
                .unwrap_or(false);
            a.validate(join).context("invalid answers")?;
            let vars = render::DcVars::from_answers(
                &a,
                a.image
                    .as_deref()
                    .unwrap_or("localhost/samba-ad-dc@sha256:<digest-after-build>"),
                join,
            );
            for (name, text) in render::render_all(&vars)? {
                println!("##### {name}\n{text}");
            }
            Ok(0)
        }
    }
}
