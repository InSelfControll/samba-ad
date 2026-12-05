#!/bin/bash
# Create one Linux client VM for the Kubernetes-hosted domain on the user's PC
# (libvirt over qemu+ssh, unprivileged user mc: everything goes through virsh
# vol-create-as / vol-upload, nothing touches the host filesystem directly).
#   mkclient.sh <name> <os> <mac> [ram-MiB=2048] [disk-GiB=20]
#   os: rocky9 | ubuntu20 | ubuntu24 | ubuntu26 | suse156
# Disk = qcow2 overlay on a once-uploaded base volume (the checksum-verified cloud
# image from tests/vm-pilot/images) in pool $POOL; NoCloud seed ISO with
#   - DHCP address, but DNS = the K8s DC pods (10.0.11.9, 10.0.11.254) and search
#     domain adk8s.internal (OPNsense does not forward the AD zone; SRV discovery
#     must reach the DCs directly),
#   - root authorized key = the controller's key (for the checks), chrony, qemu-guest-agent.
# The onboarding user for adctl (password + passwordless sudo) is created afterwards
# by onboard.sh over that key, so no password is in the seed.
set -euo pipefail
. "$(dirname "$0")/env.sh"
name=$1 os=$2 mac=$3 ram=${4:-2048} disk=${5:-20}
case $name in adk8s-*) ;; *) echo "refusing VM name $name (adk8s-* only)" >&2; exit 2;; esac
case $mac in 52:54:00:ad:02:*) ;; *) echo "refusing MAC $mac (52:54:00:ad:02:xx only)" >&2; exit 2;; esac
case $os in
  rocky9)   img=$VM_IMAGES/Rocky-9-GenericCloud-Base.latest.x86_64.qcow2; base=adk8s-base-rocky9.qcow2; chrony=chronyd ;;
  ubuntu20) img=$VM_IMAGES/focal-server-cloudimg-amd64.img;    base=adk8s-base-ubuntu2004.qcow2; chrony=chrony ;;
  ubuntu24) img=$VM_IMAGES/noble-server-cloudimg-amd64.img;    base=adk8s-base-ubuntu2404.qcow2; chrony=chrony ;;
  ubuntu26) img=$VM_IMAGES/resolute-server-cloudimg-amd64.img; base=adk8s-base-ubuntu2604.qcow2; chrony=chrony ;;
  suse156)  img=$VM_IMAGES/suse/openSUSE-Leap-15.6-Minimal-VM.x86_64-Cloud.qcow2; base=adk8s-base-suse156.qcow2; chrony=chronyd ;;
  *) echo "unknown os $os" >&2; exit 2 ;;
esac
cd "$CL_DIR"
if virsh dominfo "$name" >/dev/null 2>&1; then echo "$name already exists" >&2; exit 1; fi
if ! virsh vol-info --pool "$POOL" "$base" >/dev/null 2>&1; then
  echo "uploading base image $(basename "$img") -> $POOL/$base"
  virsh vol-create-as "$POOL" "$base" "$(stat -c %s "$img")" --format qcow2
  virsh vol-upload --pool "$POOL" "$base" "$img"
fi
virsh vol-create-as "$POOL" "$name.qcow2" "${disk}G" --format qcow2 --backing-vol "$base" --backing-vol-format qcow2
s=seeds/$name; mkdir -p "$s"
printf 'instance-id: %s-1\nlocal-hostname: %s\n' "$name" "$name" > "$s/meta-data"
# Ubuntu 26.04 boots with a dracut-generated catch-all .network in /run: a renamed
# interface (set-name) only matches netplan's file after a second boot, so keep the
# kernel name there. Ubuntu (systemd-networkd): also ignore the DNS servers/domains
# from IPv6 router advertisements and the DHCP domain, or resolved would query the
# router (which does not serve the AD zone) next to the DCs.
setname=$'    set-name: eth0\n'; nodns=''
case $os in ubuntu26) setname='' ;; esac
case $os in ubuntu*) nodns="write_files:
  - path: /etc/systemd/network/10-netplan-lan.network.d/50-no-ra-dns.conf
    content: |
      # AD clients resolve only through the DCs
      [IPv6AcceptRA]
      UseDNS=no
      UseDomains=no

      [DHCPv4]
      UseDomains=no" ;; esac
cat > "$s/network-config" <<N
version: 2
ethernets:
  lan:
    match: {macaddress: "$mac"}
$setname    dhcp4: true
    dhcp4-overrides: {use-dns: false}
    nameservers:
      search: [$DOMAIN]
      addresses: [$DC1_IP, $DC2_IP]
N
cat > "$s/user-data" <<U
#cloud-config
hostname: $name
fqdn: $name.$DOMAIN
prefer_fqdn_over_hostname: true
manage_etc_hosts: true
disable_root: false
ssh_pwauth: true
ssh_deletekeys: true
users:
  - name: root
    ssh_authorized_keys:
      - $SSH_PUBKEY
timezone: Asia/Jerusalem
package_update: true
packages: [chrony, qemu-guest-agent]
$nodns
runcmd:
  - [ sh, -c, 'systemctl enable --now $chrony.service 2>/dev/null || true' ]
  - [ sh, -c, 'systemctl enable --now qemu-guest-agent.service 2>/dev/null || true' ]
  - [ sh, -c, 'networkctl reload 2>/dev/null && systemctl restart systemd-networkd 2>/dev/null || true' ]
U
genisoimage -quiet -output "seeds/$name-seed.iso" -volid cidata -joliet -rock "$s/user-data" "$s/meta-data" "$s/network-config"
virsh vol-create-as "$POOL" "$name-seed.iso" "$(stat -c %s "seeds/$name-seed.iso")" --format raw
virsh vol-upload --pool "$POOL" "$name-seed.iso" "seeds/$name-seed.iso"
sed -e "s/adpilot-rocky/$name/g" -e "s/52:54:00:ad:01:03/$mac/" \
    -e "s#<memory unit='MiB'>2048#<memory unit='MiB'>$ram#" \
    -e "s#<title>.*</title>#<title>$name: client of the K8s-hosted domain ADK8S.INTERNAL ($os)</title>#" \
    -e "s#Created by the samba-ad VM pilot on 2026-12-03#Created by tests/k8s-pilot/clients/mkclient.sh on $(date +%F)#" \
    "$REPO/tests/vm-pilot/xml/adpilot-rocky.xml" > "xml/$name.xml"
virsh define "xml/$name.xml"
virsh start "$name"
echo "$name started ($os, $mac, ${ram} MiB, ${disk} GiB, DNS $DC1_IP $DC2_IP)"
