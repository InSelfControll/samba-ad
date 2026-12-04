# adnix-client: the booted NixOS pilot client (tests/results/nixos-pilot-*.md).
# A plain NixOS VM that imports the repository module and the policy exported
# from the pilot's Ansible data model. Built into a qcow2 by ./image.nix and
# updated afterwards with `nixos-rebuild switch --target-host` (./README.md).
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
  networking.domain = "adpilot.internal";
  networking.useDHCP = true;
  # AD clients must resolve through the DCs (SRV records); keep the DHCP
  # address but not the DHCP-provided resolver.
  networking.nameservers = [ "10.0.11.3" "10.0.11.4" ];
  networking.search = [ "adpilot.internal" ];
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

  # Target of the policy's sudo rule for linux-app-writers
  # (`systemctl restart|status app.service`), so the rule is exercised for real.
  systemd.services.app = {
    description = "Pilot placeholder application";
    wantedBy = [ "multi-user.target" ];
    serviceConfig = { ExecStart = "${pkgs.coreutils}/bin/sleep infinity"; DynamicUser = true; };
  };

  # --- the thing under test --------------------------------------------------
  services.sambaAdClient = {
    enable = true;
    realm = "ADPILOT.INTERNAL";
    policyFile = ../policy/adpilot-production.json;
    join = {
      user = "svc-linux-join";
      passwordFile = "/var/lib/samba-ad-join/password";   # delivered after boot, 0600 root
      computerOu = "OU=Linux,OU=Computers,DC=adpilot,DC=internal";
    };
  };
}
