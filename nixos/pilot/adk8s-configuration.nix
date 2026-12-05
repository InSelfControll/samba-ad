# adk8s-nix: the NixOS client of the KUBERNETES-hosted domain ADK8S.INTERNAL
# (DC pods samba-dc-dc1-0 10.0.11.9 and samba-dc-dc2-0 10.0.11.254; results in
# tests/results/k8s-clients-*.md). Same VM plumbing and module usage as the
# ADPILOT.INTERNAL client (./configuration.nix); only the domain data differs:
# realm, DNS = the DC pods, the policy exported from the K8s adctl's access
# policy (nixos/policy/adk8s-production.json) and the computer OU.
#   nix-build nixos/pilot/image.nix -A image --arg configuration ./adk8s-configuration.nix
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

  networking.hostName = "adk8s-nix";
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
