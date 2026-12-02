# Evaluation test: builds the NixOS system derivation (no switch) with the module
#   nix-build nixos/test/eval.nix -A system --dry-run   (or nix-instantiate)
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
in {
  system = eval.config.system.build.toplevel;
  sssdConf = eval.config.services.sssd.config;
  sudoers = eval.config.security.sudo.configFile;
  tmpfiles = eval.config.systemd.tmpfiles.rules;
  krb5 = eval.config.environment.etc."krb5.conf".text;
}
