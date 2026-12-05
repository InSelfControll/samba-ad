#!/bin/bash
# Access-provider login matrix on a pilot Linux client (docs/linux-clients.md#access-provider):
# password AND public-key SSH logins for every account state, run from the controller.
#   access_matrix.sh <client-ip> [label]
# Fixtures in ADPILOT.INTERNAL: alice (login-production), erin (no login group),
# gina (only in linux-login-nested, nested in linux-login-all), hank (login-all,
# accountExpires 2020-01-01), dave (login-all; disabled during the test).
# The key pair tests/vm-pilot/tmp/matrixkey is authorized for dave/erin/gina/hank
# on the client first (as root, over the controller key).
set -uo pipefail
cd "$(dirname "$0")"
H=$1 LABEL=${2:-$1}
DC="./vssh root@10.0.11.7"
[[ -f tmp/matrixkey ]] || ssh-keygen -q -t ed25519 -N "" -f tmp/matrixkey
PUB=$(cat tmp/matrixkey.pub)
r() { ./vssh root@"$H" "$@" 2>/dev/null; }
for u in dave erin gina hank; do
  r "getent passwd $u >/dev/null && mkdir -p /home/$u/.ssh && printf '%s\n' '$PUB' > /home/$u/.ssh/authorized_keys && chown -R $u:linux-users /home/$u && chmod 700 /home/$u /home/$u/.ssh && chmod 600 /home/$u/.ssh/authorized_keys && (command -v restorecon >/dev/null && restorecon -R /home/$u || true)" >/dev/null
done
pw_login() { timeout 60 ../k8s-pilot/pwssh.py "$1@$H" "secrets/user_$1" 'echo LOGIN-OK' 2>&1; }
key_login() { ssh -o LogLevel=ERROR -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -i tmp/matrixkey -o IdentitiesOnly=yes \
  -o PreferredAuthentications=publickey -o PasswordAuthentication=no -o KbdInteractiveAuthentication=no -o GSSAPIAuthentication=no \
  -o BatchMode=yes -o ConnectTimeout=15 "$1@$H" 'echo LOGIN-OK' 2>&1; }
verdict() { [[ $1 == *LOGIN-OK* ]] && echo allow || echo deny; }
row() { # user method state output
  local v; v=$(verdict "$4")
  printf '| %s | %s | %s | **%s** | %s |\n' "$1" "$2" "$3" "$v" \
    "$(echo "$4" | grep -v '^$' | grep -vi 'authenticated to\|Connection to\|Transferred\|Bytes per second\|Permanently added' | tail -1 | cut -c1-90 | sed 's/|/\\|/g')"
  # OpenSSH >= 9.8 PerSourcePenalties: 3 failed authentications from one source in a
  # row block the next connections for a while; let the penalty decay after each denial
  [[ $v == deny ]] && sleep 16
}
case_user() { row "$1" password "$2" "$(pw_login "$1")"; row "$1" key "$2" "$(key_login "$1")"; }
uac() { $DC "podman exec samba-dc ldbsearch -H /var/lib/samba/private/sam.ldb '(sAMAccountName=dave)' userAccountControl 2>/dev/null | sed -n 's/^userAccountControl: //p'" 2>/dev/null; }
wait_dc2() { for _ in $(seq 1 30); do [[ $(./vssh root@10.0.11.8 "podman exec samba-dc ldbsearch -H /var/lib/samba/private/sam.ldb '(sAMAccountName=dave)' userAccountControl 2>/dev/null | sed -n 's/^userAccountControl: //p'" 2>/dev/null) == "$1" ]] && return 0; sleep 2; done; return 1; }

os=$(r "sed -n 's/^PRETTY_NAME=//p' /etc/os-release" | tr -d '"'); sv=$(r 'sssd --version'); ov=$(r 'ssh -V 2>&1' | cut -d, -f1)
ap=$(r 'grep -hE "^access_provider" /etc/sssd/sssd.conf /var/lib/sssd/sssd.conf 2>/dev/null' | head -1 | tr -d ' ')
echo "### $LABEL ($os; SSSD $sv; $ov; $ap)"
echo
echo "| user | method | account state | result | last line |"
echo "|---|---|---|---|---|"
row alice password "allowed (linux-login-production)" "$(pw_login alice)"
case_user erin "no login group"
case_user gina "nested group only (linux-login-nested in linux-login-all)"
case_user hank "accountExpires in the past"
uac0=$(uac)
case_user dave "enabled (linux-login-all)"
$DC 'podman exec samba-dc adposix user disable dave; podman exec samba-dc samba-tool drs replicate dc2.adpilot.internal dc1.adpilot.internal DC=adpilot,DC=internal' >/dev/null 2>&1
wait_dc2 $((uac0 | 2)) || echo "warning: dc2 did not replicate the disable"
sleep 6   # previous lookup of dave is younger than pam_id_timeout (5 s)
case_user dave "DISABLED"
$DC 'podman exec samba-dc adposix user enable dave; podman exec samba-dc samba-tool drs replicate dc2.adpilot.internal dc1.adpilot.internal DC=adpilot,DC=internal' >/dev/null 2>&1
wait_dc2 "$uac0" || echo "warning: dc2 did not replicate the enable"
sleep 6
row dave password "re-enabled" "$(pw_login dave)"
echo
echo "server side: $(r 'journalctl --no-pager -o cat -n 400' | grep -E 'pam_sss.sshd:account' | tail -1 | cut -c1-120)"
