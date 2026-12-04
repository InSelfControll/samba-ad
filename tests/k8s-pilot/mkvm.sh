#!/bin/bash
# Create one Rocky 9 cloud-image VM on the PC (libvirt, network vlan11, DHCP).
#   mkvm.sh <name> <mac> <ram-MiB> <disk-GiB> [extra packages...]
# Disk = qcow2 overlay on a once-uploaded base volume in pool $POOL; NoCloud seed ISO.
set -euo pipefail
. "$(dirname "$0")/env.sh"
name=$1 mac=$2 ram=$3 disk=$4; shift 4
case $name in adk8s-*|adnix-*) ;; *) echo "refusing VM name $name" >&2; exit 2;; esac
cd "$PILOT_DIR"
if ! virsh vol-info --pool "$POOL" "$BASE_VOL" >/dev/null 2>&1; then
  size=$(stat -c %s "$BASE_IMG_LOCAL")
  virsh vol-create-as "$POOL" "$BASE_VOL" "$size" --format qcow2
  virsh vol-upload --pool "$POOL" "$BASE_VOL" "$BASE_IMG_LOCAL"
fi
virsh vol-create-as "$POOL" "$name.qcow2" "${disk}G" --format qcow2 \
  --backing-vol "$BASE_VOL" --backing-vol-format qcow2
s=seeds/$name; mkdir -p "$s"
printf 'instance-id: %s-1\nlocal-hostname: %s\n' "$name" "$name" > "$s/meta-data"
cat > "$s/network-config" <<N
version: 2
ethernets:
  lan:
    match: {macaddress: "$mac"}
    set-name: eth0
    dhcp4: true
N
pk=$(printf '%s, ' chrony qemu-guest-agent "$@")
cat > "$s/user-data" <<U
#cloud-config
hostname: $name
manage_etc_hosts: true
disable_root: false
ssh_pwauth: false
users:
  - name: root
    ssh_authorized_keys:
      - $SSH_PUBKEY
timezone: Asia/Jerusalem
packages: [${pk%, }]
runcmd:
  - [ systemctl, enable, --now, chronyd.service, qemu-guest-agent.service ]
U
genisoimage -quiet -output "seeds/$name-seed.iso" -volid cidata -joliet -rock "$s/user-data" "$s/meta-data" "$s/network-config"
virsh vol-create-as "$POOL" "$name-seed.iso" "$(stat -c %s "seeds/$name-seed.iso")" --format raw
virsh vol-upload --pool "$POOL" "$name-seed.iso" "seeds/$name-seed.iso"
sed -e "s/adpilot-rocky/$name/g" -e "s/52:54:00:ad:01:03/$mac/" \
    -e "s#<memory unit='MiB'>2048#<memory unit='MiB'>$ram#" \
    -e "s#<title>.*</title>#<title>$name: Samba AD K8s/NixOS pilot</title>#" \
    -e "s#Created by the samba-ad VM pilot on 2026-12-03#Created by the samba-ad K8s/NixOS pilot on $(date +%F)#" \
    "$REPO/tests/vm-pilot/xml/adpilot-rocky.xml" > "xml/$name.xml"
virsh define "xml/$name.xml"
virsh start "$name"
