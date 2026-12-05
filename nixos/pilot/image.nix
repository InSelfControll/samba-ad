# Builds the pilot VM's disk image (qcow2, BIOS/GRUB, single ext4 root) and its
# system closure as an unprivileged user:
#   nix-build nixos/pilot/image.nix -A image -o result-image     # result-image/nixos.qcow2
#   nix-build nixos/pilot/image.nix -A system                    # toplevel only
#   --arg configuration ./other.nix                              # another VM configuration
{ nixpkgs ? <nixpkgs>, configuration ? ./configuration.nix }:
let
  eval = import "${nixpkgs}/nixos/lib/eval-config.nix" {
    system = "x86_64-linux";
    modules = [ configuration ];
  };
in
{
  system = eval.config.system.build.toplevel;
  pamSshd = eval.config.environment.etc."pam.d/sshd".source;
  sssdConf = eval.config.services.sssd.config;
  image = import "${nixpkgs}/nixos/lib/make-disk-image.nix" {
    inherit (eval) config pkgs;
    inherit (eval.pkgs) lib;
    format = "qcow2";
    partitionTableType = "legacy";
    label = "nixos";
    diskSize = "auto";
    additionalSpace = "1024M";
    copyChannel = false;
  };
}
