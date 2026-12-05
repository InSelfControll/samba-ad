# Evaluation test (no VM, no switch): the module evaluates against nixpkgs and
# generates what the booted pilot (nixos/pilot, tests/results/nixos-pilot-*.md)
# showed to be required.
#   nix-instantiate --eval --strict nixos/test/eval.nix -A checks    # all true
#   nix-instantiate nixos/test/eval.nix -A system                    # system derivation instantiates
{ nixpkgs ? <nixpkgs> }:
let
  eval = import "${nixpkgs}/nixos/lib/eval-config.nix" {
    system = "x86_64-linux";
    modules = [
      ../samba-ad-client.nix
      ({ ... }: {
        boot.loader.grub.enable = false;
        fileSystems."/" = { device = "/dev/sda1"; fsType = "ext4"; };
        system.stateVersion = "25.11";
        networking.hostName = "nixclient";
        services.openssh.enable = true;
        services.sambaAdClient = {
          enable = true;
          realm = "AD.EXAMPLE.COM";
          policyFile = ../policy/production.json;
          join.passwordFile = "/run/secrets/ad-join";
          join.computerOu = "OU=Linux,OU=Computers,DC=ad,DC=example,DC=com";
        };
      })
    ];
  };
  evalSimple = import "${nixpkgs}/nixos/lib/eval-config.nix" {
    system = "x86_64-linux";
    modules = eval.options._module.args.value.modules or [ ] ++ [
      ../samba-ad-client.nix
      ({ ... }: {
        boot.loader.grub.enable = false;
        fileSystems."/" = { device = "/dev/sda1"; fsType = "ext4"; };
        system.stateVersion = "25.11";
        networking.hostName = "nixclient";
        services.openssh.enable = true;
        services.sambaAdClient = {
          enable = true;
          realm = "AD.EXAMPLE.COM";
          policyFile = ../policy/production.json;
          accessProvider = "simple";
        };
      })
    ];
  };
  cfg = eval.config;
  lib = eval.pkgs.lib;
  pam = svc: cfg.security.pam.services.${svc}.text;
  has = lib.hasInfix;
  sudoers = cfg.security.sudo.configFile;
  sssd = cfg.services.sssd.config;
  dirs = cfg.systemd.services.samba-ad-directories;
  filt = cfg.systemd.services.samba-ad-access-filter;
  sssdSimple = evalSimple.config.services.sssd.config;
  join = cfg.systemd.services.samba-ad-join;
in {
  system = cfg.system.build.toplevel;
  sssdConf = sssd;
  inherit sudoers;
  pamSshd = pam "sshd";
  krb5 = cfg.environment.etc."krb5.conf".text;

  checks = {
    # the SSSD access decision is enforced, and local users do not depend on SSSD
    pamAccountStrict = lib.all (s: has "account [default=bad success=ok user_unknown=ignore]" (pam s)) [ "sshd" "login" "sudo" "su" ];
    pamLocalUsersSkipSss = lib.all (s: has "pam_localuser.so" (pam s)) [ "sshd" "login" "sudo" ];
    # SSSD is the only AD login path
    pamNoKrb5 = !(has "pam_krb5" (pam "sshd")) && !(has "pam_ccreds" (pam "sshd"));
    # disabled-account message: pam_sss perm_denied -> pam_echo, sshd keyboard-interactive
    pamDisabledMessage = has "perm_denied=ok default=1] " (pam "sshd") && has "pam_echo.so file=" (pam "sshd");
    sshdKbdInteractive = cfg.services.openssh.settings.KbdInteractiveAuthentication && cfg.services.openssh.settings.UsePAM;
    pamMkhomedir = has "pam_mkhomedir.so" (pam "sshd") && has "umask=0077" (pam "sshd");
    # policy -> sssd.conf / sudoers / directories
    # access_provider = ad (default): filter from the env file the oneshot writes before sssd; fail-closed
    sssdAdFilter = has "access_provider = ad" sssd && has "ad_access_filter = \${AD_ACCESS_FILTER}" sssd && !(has "simple_allow_groups" sssd);
    sssdFilterEnvFile = cfg.services.sssd.environmentFile == "/var/lib/samba-ad-client/access-filter.env"
      && lib.elem "samba-ad-access-filter.service" cfg.systemd.services.sssd.requires
      && cfg.systemd.services.sssd.unitConfig.AssertPathExists == "/var/lib/samba-ad-client/access-filter.env";
    accessFilterUnit = has "ad-access-filter.py write --format env" filt.script && has "linux-login-all linux-login-production" filt.script
      && has "--keep-on-failure" filt.script && lib.elem "sssd.service" filt.before
      && cfg.systemd.timers.samba-ad-access-filter.timerConfig.OnUnitActiveSec == "1h";
    # accessProvider = "simple" keeps the previous rendering
    sssdSimpleProvider = has "access_provider = simple" sssdSimple && has "simple_allow_groups = linux-login-all, linux-login-production" sssdSimple
      && !(evalSimple.config.systemd.services ? samba-ad-access-filter);
    sssdNoIdMapping = has "ldap_id_mapping = false" sssd && has "ad_gpo_access_control = disabled" sssd;
    sssdShellFallback = has "shell_fallback = /run/current-system/sw/bin/bash" sssd;
    sssdMessages = has "pam_account_expired_message = Your account has expired. Contact IT." sssd;
    # revocation window 300 -> the same derived values as the role (docs/linux-clients.md#revocation)
    sssdRevocation = has "entry_cache_timeout = 150" sssd && has "memcache_timeout = 150" sssd && has "refresh_expired_interval = 112" sssd
      && has "pam_id_timeout = 5" sssd && has "pac_lifetime = 5" sssd && has "pam_initgroups_scheme = always" sssd;
    sudoRewritten = has "%linux-app-writers" sudoers && has "/run/current-system/sw/bin/systemctl restart app.service" sudoers && !(has "/usr/bin/systemctl" sudoers);
    sudoAdmins = has "%linux-admins-production" sudoers;
    sudoersFilesOnly = cfg.system.nssDatabases.sudoers == [ "files" ];
    directoriesAfterSssd = lib.elem "sssd.service" dirs.after && has "systemd-tmpfiles --create" dirs.script;
    directoriesNotInBootTmpfiles = !(lib.any (has "/srv/app") cfg.systemd.tmpfiles.rules);
    joinOnce = lib.elem "!/etc/krb5.keytab" join.unitConfig.ConditionPathExists && has "--stdin-password" join.script && !(has "/nix/store" cfg.services.sambaAdClient.join.passwordFile);
    sssdNeedsKeytab = cfg.systemd.services.sssd.unitConfig.ConditionPathExists == "/etc/krb5.keytab";
  };
}
