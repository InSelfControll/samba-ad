#!/bin/bash
# Client checks on a joined pilot Linux host, from the controller (the B01-B05/
# B07/B11 set the other pilot clients went through, plus the access-provider
# state). Prints "ok"/"FAIL" lines.   client_checks.sh <ip> [reference-ip]
set -uo pipefail
cd "$(dirname "$0")"
H=$1 REF=${2:-10.0.11.5} DC="./vssh root@10.0.11.7"
pass=0 fail=0
ok() { pass=$((pass+1)); echo "  ok   $*"; }
bad() { fail=$((fail+1)); echo "  FAIL $*"; }
r() { ./vssh root@"$H" "$@" 2>/dev/null; }
u() { # user 'cmd' [prompts] -> output (password over a pty, from the secrets file)
  timeout 90 ../k8s-pilot/pwssh.py --prompts "${3:-1}" "$1@$H" "secrets/user_$1" "$2" 2>&1 | grep -v 'Permanently added'; }
settle() { sleep 16; }   # OpenSSH >= 9.8 PerSourcePenalties after a refused login

echo "== $(r "sed -n 's/^PRETTY_NAME=//p' /etc/os-release" | tr -d '"'); SSSD $(r 'sssd --version'); $(r 'ssh -V 2>&1' | cut -d, -f1); $(r 'grep -E ^access_provider /etc/sssd/sssd.conf' | tr -d ' ')"
r 'adcli testjoin --domain=adpilot.internal' | grep -qi 'validated join' && ok "adcli testjoin validated" || bad "adcli testjoin"
for user in alice dave; do
  a=$(r "id $user"); b=$(./vssh root@$REF "id $user" 2>/dev/null)
  [[ -n $a && ${a%% *} == "${b%% *}" && $(echo "$a" | sed 's/.*groups=//' | tr ',' '\n' | sort | tr '\n' ' ') == $(echo "$b" | sed 's/.*groups=//' | tr ',' '\n' | sort | tr '\n' ' ') ]] \
    && ok "uid/gid/groups of $user identical to $REF: ${a%% *} ${a#* }" || bad "id $user differs: $a | $b"
done
o=$(u alice 'echo LOGIN-OK; id -un; stat -c "%a %U:%G %n" "$HOME"'); [[ $o == *LOGIN-OK* && $o == *"700 alice:linux-users /home/alice"* ]] && ok "login alice (login-production), home /home/alice 700 alice:linux-users" || bad "login alice / home: $(echo "$o" | tail -2 | tr '\n' ' ')"
o=$(u dave 'echo LOGIN-OK'); [[ $o == *LOGIN-OK* ]] && ok "login dave (login-all)" || bad "login dave: $(echo "$o" | tail -1)"
o=$(u erin 'echo LOGIN-OK'); [[ $o != *LOGIN-OK* ]] && ok "login erin (no login group) refused" || bad "erin logged in"; settle
o=$(u alice 'sudo id -u; echo rc=$?' 2); [[ $o == *$'\n0\n'* && $o == *"rc=0"* ]] && ok "sudo alice (admins-production): ALL -> uid 0" || bad "sudo alice: $(echo "$o" | tail -2 | tr '\n' ' ')"
o=$(u bob 'sudo -l 2>&1 | grep -E "systemctl" | tr "\n" " "; sudo -n id -u 2>&1 | tail -1' 2); [[ $o == *"systemctl restart app.service"* && $o == *"systemctl status app.service"* && $o != *$'\n0\n'* ]] && ok "sudo bob (app-writers): only the two systemctl app.service commands; 'sudo id' refused" || bad "sudo bob: $o"
o=$(u carol 'sudo -n true 2>&1; echo sudo-rc=$?'); [[ $o == *"sudo-rc=1"* ]] && ok "sudo carol (readers): no rule (sudo -n true exits 1)" || bad "sudo carol: $(echo "$o" | tail -2 | tr '\n' ' ')"
acl=$(r 'getfacl -p /srv/app 2>/dev/null' | grep -E '^(group|default:group):linux' | tr '\n' ' ')
[[ $acl == *"group:linux-app-writers:rwx"* && $acl == *"group:linux-app-readers:r-x"* && $acl == *"default:group:linux-app-writers:rwx"* && $acl == *"default:group:linux-app-readers:r-x"* ]] && ok "/srv/app access + default ACLs: $acl" || bad "/srv/app ACLs: $acl"
r 'rm -rf /srv/app/pilot-check' >/dev/null
o=$(u bob 'umask 077; mkdir /srv/app/pilot-check && echo data > /srv/app/pilot-check/file && echo WROTE; getfacl -p /srv/app/pilot-check/file 2>/dev/null | grep -E "^group:linux-app-(readers|writers)" | tr "\n" " "')
o2=$(u carol 'cat /srv/app/pilot-check/file; touch /srv/app/pilot-check/x 2>&1; echo touch-rc=$?')
[[ $o == *WROTE* && $o == *"group:linux-app-readers:r-x"* && $o == *"group:linux-app-writers:rwx"* && $o2 == *data* && $o2 == *"Permission denied"* && $o2 == *"touch-rc=1"* ]] && ok "default ACL inherited by a file created with umask 077 (readers r-x, writers rwx): carol reads but cannot write" || bad "ACL inheritance: $(echo "$o $o2" | tr '\n' ' ')"
o=$(u dave 'cat /srv/app/pilot-check/file 2>&1 | tail -1'); [[ $o == *"Permission denied"* ]] && ok "dave (no app group) cannot read /srv/app" || bad "dave read /srv/app: $o"
$DC 'podman exec samba-dc adposix user disable frank' >/dev/null 2>&1; sleep 6
o=$(u frank 'echo LOGIN-OK'); [[ $o == *"Your account is disabled. Contact IT."* && $o != *LOGIN-OK* ]] && ok "disabled frank: refused with the login message" || bad "disabled frank: $(echo "$o" | grep -v '^$' | tail -2 | tr '\n' '|')"
$DC 'podman exec samba-dc adposix user enable frank' >/dev/null 2>&1; settle
o=$(r 'aa-status 2>/dev/null | grep -E "profiles are in enforce"'); d=$(r 'journalctl -k --no-pager' | grep -c 'apparmor="DENIED"'); dp=$(r 'journalctl -k --no-pager' | grep 'apparmor="DENIED"' | grep -oE 'profile="[^"]*"' | sort | uniq -c | sort -rn | head -3 | tr '\n' ' ')
[[ -n $o ]] && ok "AppArmor: $o; $d denials since boot ${dp:+(profiles: $dp)}" || bad "AppArmor not enforcing"
o=$(r 'systemctl --failed --no-legend' | wc -l); [[ $o == 0 ]] && ok "no failed systemd units" || bad "failed units: $(r 'systemctl --failed --no-legend' | tr '\n' ' ')"
o=$(r 'systemctl is-active sssd ad-access-filter.timer' | tr '\n' ' '); [[ $o == "active active " ]] && ok "sssd and ad-access-filter.timer active" || bad "units: $o"
o=$(r 'tail -1 /etc/sssd/conf.d/50-ad-access-filter.conf'); [[ $o == "ad_access_filter = DOM:adpilot.internal:(|(memberOf:1.2.840.113556.1.4.1941:=CN=linux-login-all,"* ]] && ok "ad_access_filter present with the login groups' DNs" || bad "filter: $o"
o=$(r 'sssctl config-check 2>&1' | head -1); [[ $o == *"Issues identified by validators: 0"* ]] && ok "sssctl config-check: 0 issues" || bad "sssctl: $o"
o=$(r 'grep -E "^(passwd|group|sudoers):" /etc/nsswitch.conf' | tr -s ' \t\n' ' '); [[ $o == *"passwd: files sss"* && $o == *"sudoers: files"* ]] && ok "nsswitch: $o" || bad "nsswitch: $o"
o=$(r 'grep -c pam_echo /etc/pam.d/common-auth 2>/dev/null; sshd -T 2>/dev/null | grep -E "^kbdinteractiveauthentication"'); [[ $o == *1* && $o == *"yes"* ]] && ok "pam_echo step in common-auth, sshd keyboard-interactive on" || bad "pam/sshd: $o"
o=$(r 'id breakglass'); [[ $o == uid=* ]] && ok "break-glass local user: $o" || bad "no breakglass user"
echo "== $pass ok, $fail FAIL"
exit $((fail > 0))
