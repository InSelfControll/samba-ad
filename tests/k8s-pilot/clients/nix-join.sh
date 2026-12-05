#!/bin/bash
# Join adk8s-nix through the module's own unit (samba-ad-join.service): deliver the
# delegated join account's password at RUN TIME into /var/lib/samba-ad-join/password
# (0600 root, never the Nix store), start the unit, remove the file afterwards.
# Also sets the break-glass user's password (chpasswd on stdin; users.mutableUsers).
#   nix-join.sh [NAME=adnix-client] [ADDRESS]
set -euo pipefail
. "$(dirname "$0")/env.sh"
name=${1:-adnix-client}
NX=${2:-$(vm_ip "$name")}; [[ -n $NX ]] || { echo "$name has no address yet"; exit 1; }
echo "$name at $NX"
BG=$SEC/adnix_breakglass_password
[[ -s $BG ]] || (umask 077; python3 -c 'import secrets,string; a=string.ascii_letters+string.digits; print("Bg-"+"".join(secrets.choice(a) for _ in range(18)))' > "$BG")
printf 'breakglass:%s\n' "$(cat "$BG")" | vssh root@"$NX" chpasswd
if vssh root@"$NX" 'test -f /etc/krb5.keytab'; then echo "already joined (keytab present)"; else
  vssh root@"$NX" 'umask 077; mkdir -p /var/lib/samba-ad-join; cat > /var/lib/samba-ad-join/password; chmod 600 /var/lib/samba-ad-join/password' < "$SEC/join_password"
  vssh root@"$NX" 'systemctl start samba-ad-join.service; rc=$?; rm -f /var/lib/samba-ad-join/password; journalctl -u samba-ad-join --no-pager -o cat | tail -5; exit $rc'
fi
vssh root@"$NX" 'systemctl is-active sssd samba-ad-directories samba-ad-access-filter.timer | tr "\n" " "; echo; adcli testjoin --domain=adk8s.internal; klist -kt /etc/krb5.keytab | awk "NR>3{print \$4}" | sort -u | tr "\n" " "; echo; grep -E "ad_domain|krb5_realm|ad_server" /etc/sssd/sssd.conf; cat /etc/resolv.conf | grep -E "^(nameserver|search)"'
