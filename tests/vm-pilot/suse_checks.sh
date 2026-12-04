#!/bin/bash
# Client checks on a freshly joined pilot Linux host (the B01–B04/B07 set the
# other pilot clients went through). Usage: suse_checks.sh <ip> <reference-ip>
set -uo pipefail
cd "$(dirname "$0")"
H=$1 REF=${2:-10.0.11.5}
SSHO=(-o PreferredAuthentications=keyboard-interactive -o PubkeyAuthentication=no -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=15 -o LogLevel=ERROR)
u(){ SSHPASS="$(tr -d '\r\n' < secrets/user_$1)" sshpass -e ssh "${SSHO[@]}" "$1@$H" "${@:2}" 2>&1; }
r(){ ./vssh root@$H "$@" 2>/dev/null; }
echo "== $(r 'cat /etc/os-release | sed -n s/^PRETTY_NAME=//p'); sssd $(r 'sssd --version'); $(r 'adcli testjoin --domain=adpilot.internal 2>&1 | tail -1')"
echo "== uid/gid alice: here $(r 'id alice') | reference $(./vssh root@$REF 'id alice' 2>/dev/null)"
echo "== uid/gid dave:  here $(r 'id dave')"
echo "== login alice (login-production): $(u alice 'echo LOGIN-OK; id -un')"
echo "== login dave (login-all):          $(u dave 'echo LOGIN-OK')"
echo "== login erin (no login group):     $(u erin 'echo LOGIN-OK' | tail -1)   <- expected denied"
echo "== sudo alice (admins-production):  $(u alice 'echo \"$(tr -d \"\\r\\n\" < /dev/stdin)\" >/dev/null; sudo -n -l 2>&1 | tail -2 | tr \"\\n\" \" \"' <<<"")"
echo "== sudo -l bob (app-writers):       $(u bob 'sudo -n -l 2>&1 | grep -E \"systemctl|not allowed\" | tr \"\\n\" \" \"')"
echo "== sudo carol (readers, none):      $(u carol 'sudo -n true 2>&1 | tail -1')"
echo "== home dir alice:                  $(r 'ls -ld /home/alice 2>&1')"
echo "== /srv/app ACL:                    $(r 'getfacl -p /srv/app 2>/dev/null | grep -E \"^(group|default:group):linux\" | tr \"\\n\" \" \"')"
echo "== bob writes, carol reads, dave denied: $(u bob 'echo hi > /srv/app/bob-suse.txt && echo W-OK') $(u carol 'cat /srv/app/bob-suse.txt >/dev/null && echo R-OK') $(u dave 'cat /srv/app/bob-suse.txt 2>&1 | tail -1')"
echo "== disabled account message (frank disabled on DC):"
./vssh root@10.0.11.7 'podman exec samba-dc adposix user disable frank' >/dev/null 2>&1
SSHPASS="$(tr -d '\r\n' < secrets/user_frank)" sshpass -e ssh "${SSHO[@]}" -o LogLevel=INFO frank@$H true 2>&1 | grep -v "Permanently added" | tail -2 | sed 's/^/   /'
./vssh root@10.0.11.7 'podman exec samba-dc adposix user enable frank' >/dev/null 2>&1
echo "== AppArmor: $(r 'aa-status 2>/dev/null | grep -E \"profiles are in enforce|module is loaded\" | tr \"\\n\" \" \"') denials since boot: $(r 'journalctl -k --no-pager 2>/dev/null | grep -c \"apparmor=\\\"DENIED\\\"\"')"
echo "== PAM (pam-config): $(r 'grep -c pam_sss /etc/pam.d/common-auth /etc/pam.d/common-account /etc/pam.d/common-session | tr \"\\n\" \" \"'); nsswitch: $(r 'grep -E \"^(passwd|group):\" /etc/nsswitch.conf | tr \"\\n\\t\" \"  \"')"
echo "== sshd kbd-interactive drop-in: $(r 'cat /etc/ssh/sshd_config.d/40-ad-login-messages.conf 2>/dev/null | grep -v \"^#\" | tr \"\\n\" \" \"')"
