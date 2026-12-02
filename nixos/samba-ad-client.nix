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
in
{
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
    entryCacheTimeout = lib.mkOption { type = lib.types.ints.positive; default = 300; };
    offlineCredentialsDays = lib.mkOption { type = lib.types.ints.unsigned; default = 1; };
    breakglassUser = lib.mkOption { type = lib.types.str; default = "breakglass"; };
    commandPrefix = lib.mkOption {
      type = lib.types.str;
      default = "/run/current-system/sw/bin/";
      description = "Replacement for /usr/bin/, /bin/ etc. in sudo command paths from the shared policy.";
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
        access_provider = simple
        simple_allow_groups = ${lib.concatStringsSep ", " loginGroups}
        ad_gpo_access_control = disabled
        cache_credentials = true
        entry_cache_timeout = ${toString cfg.entryCacheTimeout}
        refresh_expired_interval = ${toString (cfg.entryCacheTimeout * 3 / 4)}
        krb5_store_password_if_offline = false
        dyndns_update = true
        dyndns_update_ptr = false
        enumerate = false

        [nss]
        filter_users = root, ${cfg.breakglassUser}
        filter_groups = root, wheel, ${cfg.breakglassUser}

        [pam]
        offline_credentials_expiration = ${toString cfg.offlineCredentialsDays}
        offline_failed_login_attempts = 3
        offline_failed_login_delay = 5
      '';
    };

    # AD users have /home/<user> from unixHomeDirectory; create on first login.
    security.pam.services.sshd.makeHomeDir = true;
    security.pam.services.login.makeHomeDir = true;

    # Sudo rules are generated from the same policy as Ansible-managed hosts.
    security.sudo.extraRules = map sudoRule policy.sudo;

    # Managed directories: ownership/mode + access and default ACLs, non-recursive.
    systemd.tmpfiles.rules = lib.concatMap (d: [
      "d ${d.path} ${d.mode} ${d.owner} ${d.group} -"
      "a+ ${d.path} - - - - ${aclSpec d}"
    ]) policy.directories;

    # Domain join is the one imperative step: run once when no keytab exists.
    systemd.services.samba-ad-join = lib.mkIf (cfg.join.passwordFile != null) {
      description = "Join ${cfg.domain} with adcli";
      wantedBy = [ "multi-user.target" ];
      before = [ "sssd.service" ];
      after = [ "network-online.target" ];
      wants = [ "network-online.target" ];
      unitConfig.ConditionPathExists = "!/etc/krb5.keytab";
      serviceConfig = {
        Type = "oneshot";
        RemainAfterExit = true;
        UMask = "0077";
      };
      script = ''
        ${pkgs.adcli}/bin/adcli join --domain=${cfg.domain} --domain-realm=${cfg.realm} \
          --login-user=${cfg.join.user} --stdin-password \
          ${lib.optionalString (cfg.join.computerOu != "") "--domain-ou=${cfg.join.computerOu}"} \
          < ${lib.escapeShellArg cfg.join.passwordFile}
        chmod 0600 /etc/krb5.keytab
      '';
    };
  };
}
