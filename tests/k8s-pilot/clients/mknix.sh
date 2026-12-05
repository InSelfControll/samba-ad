#!/bin/bash
# Build and define adk8s-nix, the NixOS 25.11 client of the K8s-hosted domain:
#   1. sync nixos/ (+ the access-filter helper the module ships) to the PC,
#   2. nix-build nixos/pilot/image.nix -A image --arg configuration ./adk8s-configuration.nix
#      as the unprivileged user mc (make-disk-image: qcow2, BIOS/GRUB, ext4 "nixos"),
#   3. upload it into pool $POOL from the PC itself (virsh as mc, local socket),
#      resize to 20 GiB, define the domain from the pilot XML template (no seed
#      ISO: the configuration carries DHCP + DNS = the DC pods + SSH keys), start.
# The join password is NOT in the image: join.sh delivers it at run time.
#   mknix.sh            (idempotent for the build; refuses if the VM exists)
set -euo pipefail
. "$(dirname "$0")/env.sh"
name=adk8s-nix mac=$NIX_MAC ram=2048
PC="ssh -i /root/.ssh/id_rsa -o IdentitiesOnly=yes -o BatchMode=yes mc@10.0.11.23"
cd "$CL_DIR"
if virsh dominfo "$name" >/dev/null 2>&1; then echo "$name already exists" >&2; exit 1; fi
tar -C "$REPO" -cf - nixos ansible/roles/sssd_client/files/ad-access-filter.py | $PC 'rm -rf ~/adnix-pilot/nixos ~/adnix-pilot/ansible && mkdir -p ~/adnix-pilot && tar -C ~/adnix-pilot -xf -'
$PC 'cd ~/adnix-pilot && nix-build nixos/pilot/image.nix -A image --arg configuration ./nixos/pilot/adk8s-configuration.nix -o result-adk8s-image 2>&1 | tail -3'
img=$($PC 'readlink -f ~/adnix-pilot/result-adk8s-image')/nixos.qcow2
size=$($PC "stat -c %s $img")
echo "image $img ($size bytes)"
$PC "virsh -c qemu:///system vol-create-as $POOL $name.qcow2 $size --format qcow2 && virsh -c qemu:///system vol-upload --pool $POOL $name.qcow2 $img && virsh -c qemu:///system vol-resize --pool $POOL $name.qcow2 20G"
sed -e "s/adpilot-rocky/$name/g" -e "s/52:54:00:ad:01:03/$mac/" \
    -e "s#<memory unit='MiB'>2048#<memory unit='MiB'>$ram#" \
    -e "/device='cdrom'/,/<\/disk>/d" \
    -e "s#<title>.*</title>#<title>$name: client of the K8s-hosted domain ADK8S.INTERNAL (NixOS 25.11)</title>#" \
    -e "s#Created by the samba-ad VM pilot on 2026-12-03#Created by tests/k8s-pilot/clients/mknix.sh on $(date +%F)#" \
    "$REPO/tests/vm-pilot/xml/adpilot-rocky.xml" > "xml/$name.xml"
grep -q cdrom "xml/$name.xml" && { echo "cdrom still in xml"; exit 1; }
virsh define "xml/$name.xml"
virsh start "$name"
echo "$name started (NixOS, $mac, ${ram} MiB)"
