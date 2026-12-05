# adnix-client: the booted NixOS pilot client, since 2026-12-05 a member of the
# KUBERNETES-hosted domain ADK8S.INTERNAL (DC pods samba-dc-dc1-0 10.0.11.9 and
# samba-dc-dc2-0 10.0.11.254; it was an ADPILOT.INTERNAL client before, see
# tests/results/k8s-clients-2026-12-05.md for the move). A plain NixOS VM that
# imports the repository module and the policy exported from the K8s adctl's
# access policy (tests/k8s-pilot/clients/20-export-nix-policy.sh). Built into a
# qcow2 by ./image.nix and updated with `nixos-rebuild switch --target-host`
# (./deploy.sh).
{ config, lib, pkgs, modulesPath, ... }:
{
  imports = [
    (modulesPath + "/profiles/qemu-guest.nix")
    ../samba-ad-client.nix
  ];

  # --- VM plumbing ---------------------------------------------------------
  boot.loader.grub.device = "/dev/vda";
  boot.loader.timeout = 1;
  boot.kernelParams = [ "console=ttyS0,115200" "console=tty0" ];
  boot.growPartition = true;
  fileSystems."/" = { device = "/dev/disk/by-label/nixos"; fsType = "ext4"; autoResize = true; };
  services.qemuGuest.enable = true;
  system.stateVersion = "25.11";
  time.timeZone = "Asia/Jerusalem";

  networking.hostName = "adnix-client";
  networking.domain = "adk8s.internal";
  networking.useDHCP = true;
  # AD clients must resolve through the DCs (SRV records; OPNsense does not
  # forward the AD zone): keep the DHCP address but not the DHCP resolver.
  networking.nameservers = [ "10.0.11.9" "10.0.11.254" ];
  networking.search = [ "adk8s.internal" ];
  networking.dhcpcd.extraConfig = "nohook resolv.conf";
  networking.firewall.allowedTCPPorts = [ 22 ];

  services.openssh = {
    enable = true;
    settings.PermitRootLogin = "prohibit-password";
  };
  users.users.root.openssh.authorizedKeys.keyFiles = [ ./controller.pub ];

  # Local emergency administrator, independent of AD. No password in the Nix
  # store: it is set at run time (chpasswd from stdin; users.mutableUsers).
  users.users.breakglass = {
    isNormalUser = true;
    extraGroups = [ "wheel" ];
    openssh.authorizedKeys.keyFiles = [ ./controller.pub ];
  };

  environment.systemPackages = with pkgs; [ vim dig ];

  # Target of the policy's sudo rule for linux-app-writers.
  systemd.services.app = {
    description = "Pilot placeholder application";
    wantedBy = [ "multi-user.target" ];
    serviceConfig = { ExecStart = "${pkgs.coreutils}/bin/sleep infinity"; DynamicUser = true; };
  };

  # --- the thing under test --------------------------------------------------
  services.sambaAdClient = {
    enable = true;
    realm = "ADK8S.INTERNAL";
    policyFile = ../policy/adk8s-production.json;   # exported from the K8s adctl's policy
    join = {
      user = "svc-linux-join";
      passwordFile = "/var/lib/samba-ad-join/password";   # delivered after boot, 0600 root; never the store
      computerOu = "OU=Linux,OU=Computers,DC=adk8s,DC=internal";
    };
  };
}
