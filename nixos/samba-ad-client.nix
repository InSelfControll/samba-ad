# NixOS client integration for the Samba AD domain.
#
# Native NixOS options only (services.sssd, security.krb5, security.pam,
# security.sudo, systemd.tmpfiles) — no editing of generated files.
#
# Access policy has ONE source: ansible/inventories/*/group_vars/all/access_policy.yml.
# Export the effective policy for a NixOS host's inventory groups with
#   ansible-playbook playbooks/export-nixos-policy.yml -e nixos_groups=production
# and point `policyFile` at the resulting JSON.
{ config, lib, pkgs, ... }:

let
  cfg = config.services.sambaAdClient;
  policy =
    if cfg.policyFile != null then builtins.fromJSON (builtins.readFile cfg.policyFile)
    else { login_groups = [ ]; sudo = [ ]; directories = [ ]; };
  loginGroups = lib.unique (policy.login_groups ++ cfg.extraLoginGroups);

  # Policy command paths are FHS (/usr/bin/...); NixOS binaries live in the
  # system profile. Rewrite known prefixes so one policy serves both.
  rewrite = c:
    lib.foldl' (acc: p: if lib.hasPrefix p acc then cfg.commandPrefix + lib.removePrefix p acc else acc)
      c [ "/usr/bin/" "/usr/sbin/" "/bin/" "/sbin/" ];

  sudoRule = r: {
    groups = [ r.group ];
    runAs = if r.runas == "ALL" then "ALL:ALL" else r.runas;
    commands = map (c: {
      command = rewrite c;
      options = lib.optional (r.nopasswd or false) "NOPASSWD";
    }) r.commands;
  };

  aclSpec = d:
    lib.concatStringsSep "," (
      (map (e: "group:${e.group}:${e.perms}") d.acl)
      ++ lib.optionals (d.default_acl or true) (map (e: "default:group:${e.group}:${e.perms}") d.acl));

  # tmpfiles.d(5) lines for the managed directories. Kept OUT of the global
  # systemd.tmpfiles.rules: systemd-tmpfiles-setup runs at early boot, before
  # SSSD can resolve the AD groups used as owner/ACL subjects, and would fail.
  # samba-ad-directories.service applies this file once SSSD answers.
  directoriesConf = pkgs.writeText "samba-ad-directories.conf" (lib.concatMapStrings (d: ''
    d ${d.path} ${d.mode} ${d.owner} ${d.group} -
    a ${d.path} - - - - ${aclSpec d}
  '') policy.directories);
  policyGroups = lib.unique (lib.concatMap (d: [ d.group ] ++ map (e: e.group) d.acl) policy.directories);

  # access_provider = ad (docs/linux-clients.md#access-provider): the login
  # groups become an ad_access_filter of their DNs (nested membership), which
  # the host resolves in AD itself with the machine keytab before SSSD starts.
  # The filter is substituted into sssd.conf by the sssd unit (envsubst of
  # services.sssd.environmentFile); the file is written by the oneshot below.
  adFilter = cfg.accessProvider == "ad";
  accessFilterEnv = "/var/lib/samba-ad-client/access-filter.env";
  accessFilterTool = ../ansible/roles/sssd_client/files/ad-access-filter.py;
  baseDn = lib.concatMapStringsSep "," (p: "DC=${p}") (lib.splitString "." cfg.domain);
  accessFilterCmd = lib.escapeShellArgs ([
    "${pkgs.python3}/bin/python3" "${accessFilterTool}" "write" "--format" "env"
    "--path" accessFilterEnv "--mode" "0600" "--domain" cfg.domain "--realm" cfg.realm "--base" baseDn
    "--keep-on-failure" "--restart" "--no-validate"
  ] ++ map (s: "--server=${s}") cfg.adServers ++ loginGroups);

  # cache times derived from ONE window, exactly like roles/sssd_client/defaults
  window = if cfg.entryCacheTimeout != null then cfg.entryCacheTimeout else cfg.revocationWindow;
  entryCache = lib.max (window / 2) 10;
  pamIdTimeout = lib.min 5 (window / 4);

  msg = cfg.loginMessages;
  disabledMessage = if msg.revealBeforePassword then msg.disabled else msg.refused;
  oneLine = m: builtins.match "[^[:cntrl:]]{1,200}" m != null;
  disabledFile = pkgs.writeText "ad-account-disabled.txt" "${lib.replaceStrings [ "%" ] [ "%%" ] disabledMessage}\n";
in
{
  # Every PAM service must ENFORCE the SSSD access decision. NixOS' default
  # account stack is `account sufficient pam_sss.so`, where a denial
  # (simple_allow_groups) is ignored and the following pam_unix lets the AD
  # user in: found on the booted pilot, where a user in no login group could
  # log in. sssdStrictAccess turns the line into
  # `[default=bad success=ok user_unknown=ignore]`.
  #
  # That strict line alone would lock out LOCAL users whenever SSSD is not
  # running (pam_sss answers "authinfo unavailable", not "user unknown") —
  # also found on the pilot: the break-glass login failed with sssd stopped.
  # So accounts from /etc/passwd jump over the pam_sss account line (the same
  # job pam_localuser does in the RHEL authselect sssd profile) and are still
  # checked by pam_unix.
  options.security.pam.services = lib.mkOption {
    type = lib.types.attrsOf (lib.types.submodule ({ config, ... }: {
      config = lib.mkIf cfg.enable {
        sssdStrictAccess = lib.mkDefault true;
        rules.account.local-users-skip-sss = {
          order = config.rules.account.sss.order - 1;
          control = "[success=1 default=ignore]";
          modulePath = "${pkgs.linux-pam}/lib/security/pam_localuser.so";
        };
      };
    }));
  };

  options.services.sambaAdClient = {
    enable = lib.mkEnableOption "Samba AD client integration (SSSD with RFC2307 IDs)";

    realm = lib.mkOption { type = lib.types.str; example = "AD.EXAMPLE.COM"; };
    domain = lib.mkOption {
      type = lib.types.str;
      default = lib.toLower cfg.realm;
      defaultText = lib.literalExpression "lib.toLower realm";
    };
    adServers = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ ];
      description = "Preferred DCs; empty = DNS SRV discovery.";
    };
    policyFile = lib.mkOption {
      type = lib.types.nullOr lib.types.path;
      default = null;
      description = "JSON effective access policy exported from the Ansible data model.";
    };
    extraLoginGroups = lib.mkOption { type = lib.types.listOf lib.types.str; default = [ ]; };
    accessProvider = lib.mkOption {
      type = lib.types.enum [ "ad" "simple" ];
      default = "ad";
      description = ''
        SSSD access provider (docs/linux-clients.md#access-provider). "ad":
        ad_access_filter with the nested membership of the login groups' DNs,
        resolved in AD by samba-ad-access-filter.service before SSSD starts
        (fail-closed: without a filter SSSD does not start), and the account
        state (disabled, accountExpires) is checked for SSH key logins too.
        "simple": simple_allow_groups with the group names; a disabled account
        is only refused by the KDC, i.e. for password logins.
      '';
    };
    accessFilterRefresh = lib.mkOption {
      type = lib.types.str;
      default = "1h";
      description = ''
        How often the group DNs of ad_access_filter are re-resolved (a login
        group moved to another OU or renamed changes its DN; until the filter
        follows, its members are refused). systemd time span; "" disables.
      '';
    };
    revocationWindow = lib.mkOption {
      type = lib.types.ints.positive;
      default = 300;
      description = ''
        Same knob as the role's sssd_revocation_window (docs/linux-clients.md#revocation):
        the longest time (s) a host that can reach a DC keeps using cached identity
        data after AD changed. entry_cache_timeout, memcache_timeout,
        refresh_expired_interval, pam_id_timeout and pac_lifetime derive from it.
      '';
    };
    entryCacheTimeout = lib.mkOption {
      type = lib.types.nullOr lib.types.ints.positive;
      default = null;
      description = "Deprecated: the old name of revocationWindow.";
    };
    offlineCredentialsDays = lib.mkOption { type = lib.types.ints.unsigned; default = 1; };
    breakglassUser = lib.mkOption { type = lib.types.str; default = "breakglass"; };
    commandPrefix = lib.mkOption {
      type = lib.types.str;
      default = "/run/current-system/sw/bin/";
      description = "Replacement for /usr/bin/, /bin/ etc. in sudo command paths from the shared policy.";
    };

    loginMessages = {
      enable = lib.mkOption {
        type = lib.types.bool;
        default = true;
        description = ''
          Show a terminal message when an SSH login is refused because the AD
          account is disabled/locked out or expired (same behaviour as the
          Ansible sssd_client role, docs/linux-clients.md#login-messages).
          Enables sshd keyboard-interactive authentication, the only SSH
          method that carries PAM text to a refused client.
        '';
      };
      disabled = lib.mkOption { type = lib.types.str; default = "Your account is disabled. Contact IT."; };
      expired = lib.mkOption { type = lib.types.str; default = "Your account has expired. Contact IT."; };
      refused = lib.mkOption { type = lib.types.str; default = "Login refused. Contact IT."; };
      revealBeforePassword = lib.mkOption {
        type = lib.types.bool;
        default = true;
        description = "false: show `refused` instead of `disabled` (the KDC reports a disabled account before checking the password).";
      };
    };

    homeDirUmask = lib.mkOption {
      type = lib.types.str;
      default = "0077";
      description = "umask for home directories created by pam_mkhomedir on first login.";
    };

    join = {
      user = lib.mkOption { type = lib.types.str; default = "svc-linux-join"; };
      passwordFile = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        description = "Runtime path (sops-nix/agenix) to the join password. Never a Nix store path.";
      };
      computerOu = lib.mkOption { type = lib.types.str; default = ""; example = "OU=Linux,OU=Computers,DC=ad,DC=example,DC=com"; };
    };
  };

  config = lib.mkIf cfg.enable {
    assertions = [
      { assertion = !(lib.hasSuffix ".local" (lib.toLower cfg.domain)); message = "sambaAdClient: .local domains are not allowed"; }
      { assertion = loginGroups != [ ]; message = "sambaAdClient: no login groups — every AD login would be denied"; }
      { assertion = cfg.join.passwordFile == null || !(lib.hasPrefix "/nix/store" cfg.join.passwordFile);
        message = "sambaAdClient: join.passwordFile must not be in the Nix store"; }
      { assertion = lib.all oneLine [ msg.disabled msg.expired msg.refused ];
        message = "sambaAdClient: loginMessages must be one line of 1-200 printable characters"; }
    ];

    environment.systemPackages = with pkgs; [ adcli sssd krb5 acl ];

    security.krb5 = {
      enable = true;
      settings = {
        libdefaults = {
          default_realm = cfg.realm;
          dns_lookup_realm = false;
          dns_lookup_kdc = true;
          rdns = false;
          dns_canonicalize_hostname = false;
          udp_preference_limit = 0;
        };
        domain_realm = { ".${cfg.domain}" = cfg.realm; "${cfg.domain}" = cfg.realm; };
      };
    };

    # SSSD is the ONLY AD authentication path. security.krb5.enable would
    # otherwise add pam_krb5 + pam_ccreds to every PAM stack: a second login
    # mechanism that bypasses the SSSD access policy and breaks the
    # disabled-account message flow.
    security.pam.krb5.enable = lib.mkDefault false;


    services.sssd = {
      enable = true;
      config = ''
        [sssd]
        services = nss, pam
        domains = ${cfg.domain}

        [domain/${cfg.domain}]
        id_provider = ad
        auth_provider = ad
        chpass_provider = ad
        ad_domain = ${cfg.domain}
        krb5_realm = ${cfg.realm}
        ad_server = ${if cfg.adServers == [ ] then "_srv_" else lib.concatStringsSep ", " (cfg.adServers ++ [ "_srv_" ])}
        ldap_id_mapping = false
        ldap_schema = ad
        use_fully_qualified_names = false
        fallback_homedir = /home/%u
        default_shell = /run/current-system/sw/bin/bash
      '' + (if adFilter then ''
        # Login groups (${lib.concatStringsSep ", " loginGroups}) as a filter on
        # their DNs, written to ${accessFilterEnv} by samba-ad-access-filter.service
        # and substituted here when sssd starts. Never empty: the unit fails closed.
        access_provider = ad
        ad_access_filter = ''${AD_ACCESS_FILTER}
      '' else ''
        access_provider = simple
        simple_allow_groups = ${lib.concatStringsSep ", " loginGroups}
      '') + ''
        # Windows logon-rights GPOs are never evaluated on Linux, with either provider.
        ad_gpo_access_control = disabled
        cache_credentials = true
        entry_cache_timeout = ${toString entryCache}
        refresh_expired_interval = ${toString (entryCache * 3 / 4)}
        krb5_store_password_if_offline = false
        account_cache_expiration = ${toString (lib.max cfg.offlineCredentialsDays 1)}
        dyndns_update = true
        dyndns_update_ptr = false
        dyndns_refresh_interval = 43200
        dyndns_ttl = 3600
        enumerate = false
        ignore_group_members = false

        [nss]
        memcache_timeout = ${toString entryCache}
        filter_users = root, ${cfg.breakglassUser}
        filter_groups = root, wheel, sudo, adm, ${cfg.breakglassUser}
        # AD loginShell is an FHS path (/bin/bash) that does not exist on NixOS:
        # any shell missing from /etc/shells falls back to the system bash.
        allowed_shells = *
        shell_fallback = /run/current-system/sw/bin/bash

        [pac]
        # the stored PAC of the previous login must not answer the next login's
        # group/account lookup (docs/linux-clients.md#revocation)
        pac_lifetime = ${toString pamIdTimeout}

        [pam]
        pam_id_timeout = ${toString pamIdTimeout}
        pam_initgroups_scheme = always
        offline_credentials_expiration = ${toString cfg.offlineCredentialsDays}
        offline_failed_login_attempts = 3
        offline_failed_login_delay = 5
      '' + lib.optionalString msg.enable ''
        pam_account_expired_message = ${msg.expired}
        pam_account_locked_message = ${disabledMessage}
      '';
    };

    # The filter environment file for the sssd unit (nixpkgs' sssd module runs
    # envsubst over the config with this file's variables).
    services.sssd.environmentFile = lib.mkIf adFilter accessFilterEnv;

    # Resolve the login groups' DNs in AD (machine keytab, ldapsearch -Y GSSAPI)
    # and write the ad_access_filter environment file before SSSD starts; the
    # timer re-runs it so a moved/renamed group is followed (sssd is restarted
    # only when a DN changed). Fail-closed twice: the unit keeps an existing
    # file when no DC answers, and sssd.service asserts the file exists.
    systemd.services.samba-ad-access-filter = lib.mkIf adFilter {
      description = "SSSD ad_access_filter from the AD login groups";
      before = [ "sssd.service" ];
      after = [ "network-online.target" "samba-ad-join.service" ];
      wants = [ "network-online.target" ];
      unitConfig.ConditionPathExists = "/etc/krb5.keytab";
      path = [ pkgs.krb5 pkgs.openldap pkgs.adcli pkgs.coreutils config.systemd.package ];
      environment.SASL_PATH = "${pkgs.cyrus_sasl.out}/lib/sasl2";
      serviceConfig = {
        Type = "oneshot";
        UMask = "0077";
        StateDirectory = "samba-ad-client";
      };
      script = accessFilterCmd;
    };
    systemd.timers.samba-ad-access-filter = lib.mkIf (adFilter && cfg.accessFilterRefresh != "") {
      wantedBy = [ "timers.target" ];
      timerConfig = {
        OnBootSec = "10min";
        OnUnitActiveSec = cfg.accessFilterRefresh;
        RandomizedDelaySec = "2min";
      };
    };
    systemd.services.sssd = lib.mkMerge [
      # An unjoined host has no keytab: keep sssd.service from failing (and the
      # system from being "degraded") until samba-ad-join has run.
      { unitConfig.ConditionPathExists = "/etc/krb5.keytab"; }
      (lib.mkIf adFilter {
        requires = [ "samba-ad-access-filter.service" ];
        after = [ "samba-ad-access-filter.service" ];
        unitConfig.AssertPathExists = accessFilterEnv;
      })
    ];

    # Sudo rules come from files only (the policy below); SSSD runs no sudo
    # responder, so nsswitch must not send sudo to sss.
    system.nssDatabases.sudoers = lib.mkForce [ "files" ];

    # AD users have /home/<user> from unixHomeDirectory; create on first login.
    security.pam.services.sshd.makeHomeDir = true;
    security.pam.services.login.makeHomeDir = true;
    security.pam.makeHomeDir.umask = cfg.homeDirUmask;

    # Login messages (docs/linux-clients.md#login-messages). A disabled or
    # locked-out AD account makes pam_sss return PAM_PERM_DENIED in the auth
    # phase; only then pam_echo prints the text. Every other result jumps over
    # pam_echo, so the login decision is unchanged. PAM text reaches a refused
    # SSH client only over keyboard-interactive authentication.
    security.pam.services.sshd.rules.auth = lib.mkIf msg.enable {
      sss.control = lib.mkForce "[success=done new_authtok_reqd=done perm_denied=ok default=1]";
      ad-account-disabled = {
        order = config.security.pam.services.sshd.rules.auth.sss.order + 1;
        control = "[default=ignore]";
        modulePath = "${pkgs.linux-pam}/lib/security/pam_echo.so";
        args = [ "file=${disabledFile}" ];
      };
    };
    services.openssh.settings = lib.mkIf msg.enable {
      KbdInteractiveAuthentication = true;
      UsePAM = true;
    };

    # Sudo rules are generated from the same policy as Ansible-managed hosts.
    security.sudo.extraRules = map sudoRule policy.sudo;

    # Managed directories: ownership/mode + access and default ACLs, never
    # recursive. Applied with systemd-tmpfiles, but only after SSSD resolves
    # the AD groups (see directoriesConf above); re-applied on every boot and
    # whenever the policy changes (restartTriggers).
    systemd.services.samba-ad-directories = lib.mkIf (policy.directories != [ ]) {
      description = "Apply AD-group ownership and ACLs to policy-managed directories";
      wantedBy = [ "multi-user.target" ];
      after = [ "sssd.service" "samba-ad-join.service" "nss-user-lookup.target" ];
      wants = [ "sssd.service" ];
      unitConfig.ConditionPathExists = "/etc/krb5.keytab";
      restartTriggers = [ directoriesConf ];
      path = [ pkgs.getent config.systemd.package ];
      serviceConfig = {
        Type = "oneshot";
        RemainAfterExit = true;
      };
      script = ''
        # SSSD may still be connecting to a DC right after boot/join.
        for g in ${lib.escapeShellArgs policyGroups}; do
          n=0
          until getent group "$g" >/dev/null; do
            n=$((n + 1))
            if [ "$n" -ge 60 ]; then echo "AD group $g does not resolve; directories NOT changed" >&2; exit 1; fi
            sleep 2
          done
        done
        systemd-tmpfiles --create ${directoriesConf}
      '';
    };

    # Domain join is the one imperative step: runs once, when no keytab exists
    # and the runtime password file is present (at boot, or started by hand
    # after the secret was delivered: systemctl start samba-ad-join).
    systemd.services.samba-ad-join = lib.mkIf (cfg.join.passwordFile != null) {
      description = "Join ${cfg.domain} with adcli";
      wantedBy = [ "multi-user.target" ];
      before = [ "sssd.service" ];
      after = [ "network-online.target" "time-sync.target" ];
      wants = [ "network-online.target" ];
      unitConfig.ConditionPathExists = [ "!/etc/krb5.keytab" cfg.join.passwordFile ];
      serviceConfig = {
        Type = "oneshot";
        UMask = "0077";
      };
      script = ''
        ${pkgs.adcli}/bin/adcli join --domain=${cfg.domain} --domain-realm=${cfg.realm} \
          --login-user=${cfg.join.user} --stdin-password \
          --host-fqdn=${config.networking.hostName}.${cfg.domain} \
          ${lib.optionalString (cfg.join.computerOu != "") "--domain-ou=${lib.escapeShellArg cfg.join.computerOu}"} \
          ${lib.optionalString (cfg.adServers != [ ]) "--domain-controller=${lib.head cfg.adServers}"} \
          < ${lib.escapeShellArg cfg.join.passwordFile}
        chmod 0600 /etc/krb5.keytab
        # Started by hand after boot: SSSD is already running without a keytab.
        systemctl restart --no-block sssd.service
        # restart, not start: on a host that moved from another domain the oneshot
        # (RemainAfterExit) is still "active" with the OLD domain's numeric ids
        ${lib.optionalString (policy.directories != [ ]) "systemctl restart --no-block samba-ad-directories.service"}
      '';
    };
  };
}
