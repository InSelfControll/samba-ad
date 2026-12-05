#!/bin/bash
# Take one EXISTING pilot VM out of the old domain ADPILOT.INTERNAL so that the K8s
# adctl app can onboard it into ADK8S.INTERNAL (onboard.sh). Same machine, same
# short hostname; only the domain changes.        leave-adpilot.sh NAME ADDRESS
#   1. inventory of files owned by AD ids (uid/gid >= 200000): the two domains
#      allocated DIFFERENT numbers to the same names (alice 200001 -> 200000 …), so
#      anything owned by an old AD id is listed; the script stops if such files exist
#      outside /home and /srv/app (needs a reviewed migration map, never a blind chown);
#      (sudo's "lectured" markers, named by old uids, are deleted);
#   2. stop sssd + the access-filter timer; back up the old SSSD/Kerberos config to
#      /var/backups/adpilot-leave/ (root 0700; NOT the keytab); delete the keytab,
#      sssd.conf + drop-ins, the SSSD cache and the policy sudoers file (the K8s
#      app's playbook writes new ones);
#   3. old AD users' home directories (owned by old uids) are MOVED (not chowned, not
#      deleted) to /var/backups/adpilot-leave/homes/; new logins get fresh homes;
#   4. /srv/app: its pilot test content (owned by old AD ids only) moved to the backup dir; ACL entries and group dropped — they name OLD numeric gids,
#      which in ADK8S belong to other groups; the playbook recreates owner/mode/ACLs;
#   5. the old adctl's SSH key (adctl@adpilot-dc1…) is removed from root's authorized_keys;
#   6. FQDN <name>.adk8s.internal (hostnamectl + /etc/hosts); DNS = the K8s DC pods,
#      persistently per distribution (NetworkManager / netplan + networkd drop-in /
#      SUSE netconfig); cloud-init is disabled (it would rewrite the hostname, /etc/hosts
#      and on some images the network config from the old seed at every boot);
#   7. check: SRV _ldap._tcp.adk8s.internal resolves to the DC pods.
set -euo pipefail
. "$(dirname "$0")/env.sh"
name=$1 addr=$2
case $name in adpilot-*|adnix-*) ;; *) echo "refusing $name (adpilot-*/adnix-* only)" >&2; exit 2;; esac
exec > >(tee "$CL_DIR/logs/leave-adpilot-$name.log") 2>&1
echo "== $name ($addr) leaves ADPILOT.INTERNAL  $(date -u +%FT%TZ)"
vssh root@"$addr" "NAME=$name DC1=$DC1_IP DC2=$DC2_IP DOMAIN=$DOMAIN bash -s" <<'REMOTE'
set -euo pipefail
B=/var/backups/adpilot-leave; install -d -m 0700 $B $B/homes
echo "-- files owned by AD ids (>= 200000), outside /proc /sys /run /var/lib/sss:"
find / -xdev \( -path /proc -o -path /sys -o -path /run -o -path /var/lib/sss -o -path $B \) -prune -o \( -uid +199999 -o -gid +199999 \) -printf '%U:%G %p\n' 2>/dev/null > $B/ad-owned-files.txt || true
awk '{print $2}' $B/ad-owned-files.txt | awk -F/ '{print "/"$2"/"$3}' | sort | uniq -c
# sudo's per-uid "lectured" markers and time stamps are named by the OLD uid, which is
# ANOTHER user in ADK8S (a time stamp would skip that user's sudo password): dropped
for d in /var/db/sudo/lectured /var/lib/sudo/lectured /var/db/sudo/ts /var/lib/sudo/ts /run/sudo/ts; do
  rm -f $d/2[0-9][0-9][0-9][0-9][0-9]; done
# and Kerberos credential caches of the old domain's users
rm -f /tmp/krb5cc_2[0-9][0-9][0-9][0-9][0-9]_*
outside=$(awk '$2 !~ /^\/(home|srv\/app|tmp\/krb5cc_2[0-9]+_[^\/]*|var\/(db|lib)\/sudo\/(lectured|ts))(\/|$)/' $B/ad-owned-files.txt | grep -v '^$' || true)
if [ -n "$outside" ]; then echo "STOP: AD-owned files outside /home and /srv/app (need a migration map):"; echo "$outside" | head -20; exit 3; fi
echo "-- stop sssd, back up and remove the old domain's client state"
systemctl stop sssd.service ad-access-filter.timer ad-access-filter.service 2>/dev/null || true
tar -C / -czf $B/etc-before.tgz --ignore-failed-read etc/sssd etc/krb5.conf etc/krb5.conf.d etc/sudoers.d etc/hosts etc/hostname etc/resolv.conf etc/netplan etc/sysconfig/network/config 2>/dev/null || true
chmod 600 $B/etc-before.tgz
rm -f /etc/krb5.keytab /etc/sssd/sssd.conf /etc/sssd/conf.d/*.conf /etc/sudoers.d/50-ad-access-policy
rm -rf /var/lib/sss/db/* /var/lib/sss/mc/* /var/lib/sss/pubconf/kdcinfo.* 2>/dev/null || true
echo "-- old AD users' homes moved to $B/homes (ownership untouched)"
for d in /home/*; do [ -d "$d" ] || continue; u=$(stat -c %u "$d"); if [ "$u" -ge 200000 ]; then mv "$d" $B/homes/; echo "   moved $d (uid $u)"; fi; done
if [ -d /srv/app ]; then
  # pilot test data only (owned by old AD ids): moved aside with its ownership, not chowned
  if [ -n "$(ls -A /srv/app)" ]; then
    if [ -n "$(find /srv/app -mindepth 1 -uid -200000 -gid -200000 | head -1)" ]; then echo "STOP: /srv/app holds files not owned by AD ids: needs a migration map"; ls -ln /srv/app | head; exit 3; fi
    install -d -m 0700 $B/srv-app; mv /srv/app/* /srv/app/.[!.]* $B/srv-app/ 2>/dev/null || true; echo "-- /srv/app contents (old AD ids) moved to $B/srv-app:"; ls -ln $B/srv-app
  fi
  setfacl -b /srv/app; chgrp root /srv/app; echo "-- /srv/app: old-gid ACLs and group removed (playbook recreates them)"
fi
if [ -f /root/.ssh/authorized_keys ] && grep -q 'adctl@adpilot-dc1' /root/.ssh/authorized_keys; then
  sed -i '/adctl@adpilot-dc1/d' /root/.ssh/authorized_keys; echo "-- old adctl key removed from root's authorized_keys"; fi
if [ -e /etc/NIXOS ]; then
  # NixOS: hostname, /etc/hosts, resolver and SSSD/Kerberos files come from the configuration
  # (nixos/pilot/configuration.nix -> ADK8S): nixos-rebuild switch does the rest (nix-migrate.sh)
  echo "NixOS: hostname/DNS left to nixos-rebuild"; echo "LEAVE-OK"; exit 0
fi
echo "-- hostname $NAME.$DOMAIN"
hostnamectl set-hostname "$NAME.$DOMAIN" 2>/dev/null || { echo "$NAME.$DOMAIN" > /etc/hostname; hostname "$NAME.$DOMAIN"; }
sed -i "s/\b$NAME\.adpilot\.internal\b/$NAME.$DOMAIN/g" /etc/hosts
grep -q "$NAME.$DOMAIN" /etc/hosts || printf '127.0.1.1 %s %s\n' "$NAME.$DOMAIN" "$NAME" >> /etc/hosts
[ -d /etc/cloud ] && { touch /etc/cloud/cloud-init.disabled; echo "-- cloud-init disabled (/etc/cloud/cloud-init.disabled)"; }
echo "-- DNS -> $DC1 $DC2, search $DOMAIN"
if command -v nmcli >/dev/null && systemctl -q is-active NetworkManager; then
  c=$(nmcli -t -f NAME,DEVICE con show --active | awk -F: '$2!="lo"{print $1; exit}')
  nmcli con mod "$c" ipv4.dns "$DC1 $DC2" ipv4.dns-search "$DOMAIN" ipv4.ignore-auto-dns yes ipv6.ignore-auto-dns yes
  # cloud-init's 'dns = none' made resolv.conf a static file from the old seed: let NM own it
  for f in /etc/NetworkManager/conf.d/*.conf; do grep -q 'Created by cloud-init' "$f" 2>/dev/null && grep -qE '^dns *= *none' "$f" && rm -f "$f"; done
  systemctl reload NetworkManager; nmcli con up "$c" >/dev/null; sleep 2
elif [ -d /etc/netplan ] && ls /etc/netplan/*.yaml >/dev/null 2>&1; then
  [ -f /etc/netplan/60-adpilot-dns.yaml ] && mv /etc/netplan/60-adpilot-dns.yaml /etc/netplan/60-ad-dns.yaml
  sed -i -e "s/10\.0\.11\.3\b/$DC1/; s/10\.0\.11\.4\b/$DC2/; s/adpilot\.internal/$DOMAIN/g" -e 's/^# Pilot: AD clients/# AD clients/' /etc/netplan/*.yaml
  chmod 600 /etc/netplan/*.yaml
  netplan generate
  for f in /run/systemd/network/10-netplan-*.network; do
    install -d /etc/systemd/network/$(basename $f).d
    printf '# AD clients resolve only through the DCs: ignore RA RDNSS/DNSSL and the DHCP domain\n[IPv6AcceptRA]\nUseDNS=no\nUseDomains=no\n\n[DHCPv4]\nUseDomains=no\n' > /etc/systemd/network/$(basename $f).d/50-no-ra-dns.conf
  done
  netplan apply 2>&1 | grep -v -i 'permissions\|ovsdb' || true
  systemctl restart systemd-networkd   # systemd 245 (20.04) has no 'networkctl reload' for the drop-in
  sleep 4
elif [ -f /etc/sysconfig/network/config ]; then
  sed -i -e "s/^NETCONFIG_DNS_STATIC_SERVERS=.*/NETCONFIG_DNS_STATIC_SERVERS=\"$DC1 $DC2\"/" \
         -e "s/^NETCONFIG_DNS_STATIC_SEARCHLIST=.*/NETCONFIG_DNS_STATIC_SEARCHLIST=\"$DOMAIN\"/" /etc/sysconfig/network/config
  netconfig update -f
fi
grep -E '^(nameserver|search)' /etc/resolv.conf | tr '\n' ' '; echo
command -v resolvectl >/dev/null && resolvectl dns 2>/dev/null | grep -v '^Global' || true
srv=$(getent hosts dc1.$DOMAIN dc2.$DOMAIN | tr '\n' ' ')
echo "-- dc1/dc2.$DOMAIN: $srv"
case $srv in *$DC1*$DC2*|*$DC2*$DC1*) echo "LEAVE-OK" ;; *) echo "DNS check failed"; exit 4 ;; esac
REMOTE
