#!/bin/bash
# Standard client checks on one Linux VM joined to ADK8S.INTERNAL through the K8s
# adctl app, run from the controller. Prints "ok"/"FAIL" lines with evidence;
# exit 1 on any FAIL.    checks.sh NAME [GROUP]   (GROUP: production | staging)
#   production hosts get the full policy (login-all + login-production, sudo, /srv/app)
#   staging hosts get linux-login-all only (no sudo rules, no managed directory)
# Reference for identical identities: adk8s-client (joined earlier with the roles).
set -uo pipefail
. "$(dirname "$0")/env.sh"
name=$1; group=${2:-$(client_group)}; REF=${REF:-$CLIENT}
H=${ADDR:-$(vm_ip "$name")}; [[ -n $H ]] || { echo "no address for $name"; exit 1; }
exec > >(tee "$CL_DIR/logs/checks-$name.log") 2>&1
pass=0 fail=0
ok() { pass=$((pass+1)); echo "  ok   $*"; }
bad() { fail=$((fail+1)); echo "  FAIL $*"; }
r() { vssh root@"$H" "$@" 2>/dev/null </dev/null; }
u() { ulogin "$1" "$H" "$2" "${3:-1}"; }
settle() { sleep 16; }   # OpenSSH >= 9.8 PerSourcePenalties after refused logins
KEY=$CL_DIR/tmp/checkkey; [[ -f $KEY ]] || ssh-keygen -q -t ed25519 -N "" -f "$KEY"
key_login() { ssh -o LogLevel=ERROR -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -i "$KEY" -o IdentitiesOnly=yes \
  -o PreferredAuthentications=publickey -o PasswordAuthentication=no -o KbdInteractiveAuthentication=no -o GSSAPIAuthentication=no \
  -o BatchMode=yes -o ConnectTimeout=15 "$1@$H" 'echo LOGIN-OK' 2>&1; }
if [[ $group == production ]]; then ALLOWED=alice; else ALLOWED=dave; fi

echo "== $name ($H, group $group) $(date -u +%FT%TZ)"
echo "== $(r "sed -n 's/^PRETTY_NAME=//p' /etc/os-release" | tr -d '"'); SSSD $(r 'sssd --version'); $(r 'ssh -V 2>&1' | cut -d, -f1); $(r 'grep -E ^access_provider /etc/sssd/sssd.conf' | tr -d ' ')"
NIX=; r 'test -e /etc/NIXOS' && NIX=1   # NixOS client: same checks, the module's own unit/file names

# --- joined via the app, only the K8s DCs referenced ------------------------------
[[ $(alogin) == 200 ]] || echo "  (webadmin login failed)"
hs=$(api GET /api/v1/hosts | python3 -c 'import json,sys; h=[x for x in json.load(sys.stdin) if x["name"]==sys.argv[1]]; print(h[0]["join"]+" | "+h[0]["join_detail"]+" | "+h[0]["probe"]+" | "+",".join(h[0]["effective"]["Ok"]["login_groups"]) if h else "absent")' "$name")
if [[ -n $NIX && $hs == absent ]]; then ok "not in the app's Ansible inventory by design (NixOS: the native module manages the host; join state below)"
else [[ $hs == joined* ]] && ok "Servers page/API: $hs" || bad "Servers API: $hs"; fi
o=$(r 'adcli testjoin --domain=adk8s.internal 2>&1'); [[ $o == *"validated join to domain adk8s.internal"* ]] && ok "adcli testjoin: $o" || bad "adcli testjoin: $o"
o=$(r "grep -E '^(ad_domain|krb5_realm|ad_server)' /etc/sssd/sssd.conf" | tr '\n' ';'); [[ $o == *"ad_domain = adk8s.internal"* && $o == *"krb5_realm = ADK8S.INTERNAL"* && ( $o == *"ad_server = dc1.adk8s.internal, dc2.adk8s.internal, _srv_"* || ( -n $NIX && $o == *"ad_server = _srv_"* ) ) ]] && ok "sssd.conf: $o" || bad "sssd.conf: $o"
o=$(r 'grep -E "^(nameserver|search|domain)" /etc/resolv.conf; command -v resolvectl >/dev/null && resolvectl dns 2>/dev/null | grep -v "^Global" | head -2' | tr '\n' ';')
[[ ( $o == *"nameserver 10.0.11.9;nameserver 10.0.11.254"* || $o == *"10.0.11.9 10.0.11.254"* ) && $o == *adk8s.internal* ]] && ok "DNS: $o" || bad "DNS: $o"
n=$(r 'grep -rlE "adpilot\.internal|ADPILOT\.INTERNAL|10\.0\.11\.[34]\b" /etc/sssd /etc/krb5.conf /etc/krb5.conf.d /etc/resolv.conf /etc/hosts /etc/hostname 2>/dev/null; klist -kt /etc/krb5.keytab 2>/dev/null | grep -l "@ADPILOT\.INTERNAL"' | wc -l); [[ $n == 0 ]] && ok "no reference to ADPILOT.INTERNAL or its DCs 10.0.11.3/.4 (sssd, krb5, resolv.conf, hosts, hostname, keytab)" || bad "ADPILOT references: $(r 'grep -rnE "adpilot\.internal|ADPILOT\.INTERNAL|10\.0\.11\.[34]\b" /etc/sssd /etc/krb5.conf /etc/krb5.conf.d /etc/resolv.conf /etc/hosts /etc/hostname' | tr '\n' ' ')"
o=$(r 'klist -kt /etc/krb5.keytab 2>/dev/null' | grep -m1 -oE '[A-Z0-9-]+[$]@[A-Z0-9.]+'); [[ $o == "${name^^}\$@ADK8S.INTERNAL" ]] && ok "keytab principal $o" || bad "keytab principal: $o"
o=$(DC samba-tool computer show "${name^^}" --attributes=distinguishedName 2>/dev/null | grep -i distinguishedName); [[ $o == *"CN=${name^^},OU=Linux,OU=Computers,DC=adk8s,DC=internal"* ]] && ok "computer object $o" || bad "computer object: $o"

# --- identities ------------------------------------------------------------------
for user in alice dave; do
  a=$(r "id $user"); b=$(vssh root@$REF "id $user" 2>/dev/null </dev/null)
  [[ -n $a && ${a%% *} == "${b%% *}" && ${a%% *} =~ uid=20[0-9]{4} && $(echo "$a" | sed 's/.*groups=//' | tr ',' '\n' | sort | tr '\n' ' ') == $(echo "$b" | sed 's/.*groups=//' | tr ',' '\n' | sort | tr '\n' ' ') ]] \
    && ok "id $user: ${a%% *} ${a#* } (= adk8s-client; AD uidNumber/gidNumber, 200000 range)" || bad "id $user differs: $a | $b"
done

# --- logins ----------------------------------------------------------------------
r "rm -rf /home/$ALLOWED" >/dev/null
o=$(u $ALLOWED 'echo LOGIN-OK; id -un; stat -c "%a %U:%G %n" "$HOME"'); [[ $o == *LOGIN-OK* && $o == *"700 $ALLOWED:linux-users /home/$ALLOWED"* ]] && ok "login $ALLOWED (allowed by policy): password login, /home/$ALLOWED created 700 $ALLOWED:linux-users" || bad "login $ALLOWED / home: $(echo "$o" | tail -2 | tr '\n' ' ')"
if [[ $group == production ]]; then o=$(u dave 'echo LOGIN-OK'); [[ $o == *LOGIN-OK* ]] && ok "login dave (linux-login-all) allowed" || bad "login dave: $(echo "$o" | tail -1)"
else o=$(u alice 'echo LOGIN-OK'); [[ $o != *LOGIN-OK* ]] && ok "login alice (linux-login-production only) refused on a staging host: $(echo "$o" | grep -v '^$' | tail -1 | cut -c1-80)" || bad "alice logged in to a staging host"; settle; fi
o=$(u erin 'echo LOGIN-OK'); [[ $o != *LOGIN-OK* ]] && ok "login erin (no login group) refused: $(echo "$o" | grep -v '^$' | tail -1 | cut -c1-80)" || bad "erin logged in"; settle
# public-key logins: erin (no login group) and frank (disabled) have a key authorized
PUB=$(cat "$KEY.pub")
for x in erin frank; do r "getent passwd $x >/dev/null && mkdir -p /home/$x/.ssh && printf '%s\n' '$PUB' > /home/$x/.ssh/authorized_keys && chown -R $x:linux-users /home/$x && chmod 700 /home/$x /home/$x/.ssh && chmod 600 /home/$x/.ssh/authorized_keys && (command -v restorecon >/dev/null && restorecon -R /home/$x || true)" >/dev/null; done
o=$(key_login erin); [[ $o != *LOGIN-OK* ]] && ok "erin by SSH key refused (access_provider=ad filter)" || bad "erin logged in by key"; settle
DC adposix user disable frank >/dev/null 2>&1; DC samba-tool drs replicate dc2.adk8s.internal dc1.adk8s.internal DC=adk8s,DC=internal >/dev/null 2>&1; sleep 6
o=$(key_login frank); [[ $o != *LOGIN-OK* ]] && ok "frank (disabled) by SSH key refused" || bad "disabled frank logged in by key"; settle
if r 'grep -q "^ID=\"\?opensuse" /etc/os-release'; then
  # SUSE: pam-config has no hook for the pam_echo step (documented in docs/linux-clients.md): denied, no text
  o=$(u frank 'echo LOGIN-OK'); [[ $o != *LOGIN-OK* ]] && ok "frank (disabled) by password: refused (openSUSE: no login message, documented limitation of pam-config)" || bad "disabled frank logged in by password"
else
  o=$(u frank 'echo LOGIN-OK'); [[ $o == *"Your account is disabled. Contact IT."* && $o != *LOGIN-OK* ]] && ok "frank (disabled) by password: refused with the login message" || bad "disabled frank by password: $(echo "$o" | grep -v '^$' | tail -2 | tr '\n' '|')"
fi
DC adposix user enable frank >/dev/null 2>&1; DC samba-tool drs replicate dc2.adk8s.internal dc1.adk8s.internal DC=adk8s,DC=internal >/dev/null 2>&1; settle
sv=$(r 'journalctl --no-pager -o cat -n 600 2>/dev/null' | grep -E 'pam_sss\(sshd:account\): Access denied for user (erin|frank)' | tail -1 | cut -c1-110); echo "       server side: ${sv:-?}"

# --- sudo ------------------------------------------------------------------------
if [[ $group == production ]]; then
  o=$(u alice 'sudo id -u; echo rc=$?' 2); [[ $o == *$'\n0\n'* && $o == *"rc=0"* ]] && ok "sudo alice (linux-admins-production): ALL -> uid 0" || bad "sudo alice: $(echo "$o" | tail -2 | tr '\n' ' ')"
  o=$(u bob 'sudo -l 2>&1 | grep -E "systemctl" | tr "\n" " "; sudo -n id -u 2>&1 | tail -1' 2); [[ $o == *"systemctl restart app.service"* && $o == *"systemctl status app.service"* && $o != *$'\n0\n'* ]] && ok "sudo bob (linux-app-writers): only systemctl restart/status app.service; 'sudo id' refused" || bad "sudo bob: $o"
  o=$(u carol 'sudo -n true 2>&1; echo sudo-rc=$?'); [[ $o == *"sudo-rc=1"* ]] && ok "sudo carol (linux-app-readers): no rule" || bad "sudo carol: $(echo "$o" | tail -2 | tr '\n' ' ')"
  acl=$(r 'getfacl -p /srv/app 2>/dev/null' | grep -E '^(group|default:group):linux' | tr '\n' ' ')
  [[ $acl == *"group:linux-app-writers:rwx"* && $acl == *"group:linux-app-readers:r-x"* && $acl == *"default:group:linux-app-writers:rwx"* && $acl == *"default:group:linux-app-readers:r-x"* ]] && ok "/srv/app $(r 'stat -c "%a %U:%G" /srv/app') ACLs: $acl" || bad "/srv/app ACLs: $acl"
  r 'rm -rf /srv/app/k8s-check' >/dev/null
  o=$(u bob 'umask 077; mkdir /srv/app/k8s-check && echo data > /srv/app/k8s-check/file && echo WROTE; getfacl -p /srv/app/k8s-check/file 2>/dev/null | grep -E "^group:linux-app-(readers|writers)" | tr "\n" " "')
  o2=$(u carol 'cat /srv/app/k8s-check/file; touch /srv/app/k8s-check/x 2>&1; echo touch-rc=$?')
  [[ $o == *WROTE* && $o == *"group:linux-app-readers:r-x"* && $o == *"group:linux-app-writers:rwx"* && $o2 == *data* && $o2 == *"Permission denied"* && $o2 == *"touch-rc=1"* ]] && ok "default ACL inherited (bob writes with umask 077 -> readers r-x, writers rwx; carol reads, cannot write)" || bad "ACL inheritance: $(echo "$o $o2" | tr '\n' ' ')"
  o=$(u dave 'cat /srv/app/k8s-check/file 2>&1 | tail -1'); [[ $o == *"Permission denied"* ]] && ok "dave (no app group) cannot read /srv/app" || bad "dave read /srv/app: $o"
else
  o=$(u dave 'sudo -n true 2>&1; echo sudo-rc=$?'); [[ $o == *"sudo-rc=1"* ]] && ok "sudo dave: no rule on a staging host (sudo -n true exits 1)" || bad "sudo dave: $(echo "$o" | tail -2 | tr '\n' ' ')"
  o=$(r 'ls -d /srv/app 2>&1; ls /etc/sudoers.d/ | tr "\n" " "'); [[ $o == *"No such file"* ]] && ok "no /srv/app and no policy sudo rule on a staging host (sudoers.d: $(echo "$o" | tail -1))" || bad "staging host has production artefacts: $o"
fi

# --- MAC / integrity -------------------------------------------------------------
if [[ -n $NIX ]]; then
  o=$(r 'cat /sys/kernel/security/lsm 2>/dev/null'); ok "NixOS: no SELinux/AppArmor policy shipped by default (LSMs: $o) - N/A, nothing disabled for AD"
elif r 'command -v getenforce' >/dev/null; then
  o=$(r 'getenforce'); d=$(r 'ausearch -m avc -ts boot 2>/dev/null | grep -c "^type=AVC"'); dp=$(r 'ausearch -m avc -ts boot 2>/dev/null' | grep -oE 'comm="[^"]*"' | sort | uniq -c | sort -rn | head -3 | tr '\n' ' ')
  [[ $o == Enforcing ]] && ok "SELinux Enforcing; $d AVCs since boot ${dp:+($dp)}" || bad "SELinux: $o"
else
  o=$(r 'aa-status 2>/dev/null | grep -E "profiles are in enforce"'); d=$(r 'journalctl -k --no-pager' | grep -c 'apparmor="DENIED"'); dp=$(r 'journalctl -k --no-pager' | grep 'apparmor="DENIED"' | grep -oE 'profile="[^"]*"' | sort | uniq -c | sort -rn | head -3 | tr '\n' ' ')
  [[ -n $o ]] && ok "AppArmor: $o; $d denials since boot ${dp:+(profiles: $dp)}" || bad "AppArmor not enforcing"
fi
# systemd-machine-id-commit timed out at the cloud image's FIRST boot on some pilot VMs (days before
# the domain move; unrelated to AD): reported, not counted
pre=$(r 'systemctl --failed --no-legend --plain' | awk '$1=="systemd-machine-id-commit.service"{print $1}')
[[ -n $pre ]] && echo "       note: $pre failed at first boot ($(r 'journalctl -u systemd-machine-id-commit --no-pager -o short-iso | grep -m1 Failed | cut -c1-25'))"
o=$(r 'systemctl --failed --no-legend --plain' | grep -v '^systemd-machine-id-commit.service' | wc -l); [[ $o == 0 ]] && ok "no failed systemd units${pre:+ (besides the first-boot $pre)}" || bad "failed units: $(r 'systemctl --failed --no-legend --plain' | tr '\n' ' ')"
tm=ad-access-filter.timer; [[ -n $NIX ]] && tm=samba-ad-access-filter.timer
o=$(r "systemctl is-active sssd $tm" | tr '\n' ' '); [[ $o == "active active " ]] && ok "sssd and $tm active" || bad "units: $o"
if [[ -n $NIX ]]; then o=$(r 'grep ^AD_ACCESS_FILTER= /var/lib/samba-ad-client/access-filter.env' | sed 's/^AD_ACCESS_FILTER=/ad_access_filter = /'); else o=$(r 'tail -1 /etc/sssd/conf.d/50-ad-access-filter.conf'); fi; [[ $o == "ad_access_filter = DOM:adk8s.internal:"* && $o == *"memberOf:1.2.840.113556.1.4.1941:=CN=linux-login-all,CN=Users,DC=adk8s,DC=internal"* ]] && ok "ad_access_filter carries the K8s domain's login group DNs" || bad "filter: $o"
o=$(r 'sssctl config-check 2>&1' | head -1); [[ $o == *"Issues identified by validators: 0"* ]] && ok "sssctl config-check: 0 issues" || bad "sssctl: $o"
o=$(r 'grep -E "^(passwd|group|sudoers):" /etc/nsswitch.conf' | tr -s ' \t\n' ' '); [[ $o == *"passwd: files sss"* && $o == *"sudoers: files"* ]] && ok "nsswitch: $o" || bad "nsswitch: $o"

# --- break-glass -----------------------------------------------------------------
o=$(r 'id breakglass'); [[ $o == uid=* ]] && ok "break-glass local user: $o" || bad "no breakglass user"
o=$(timeout 120 "$PILOT_DIR/pwssh.py" --prompts 2 "breakglass@$H" "${BG:-$SEC/breakglass_password}" 'id -un; sudo id -u; echo rc=$?' 2>&1); [[ $o == *breakglass* && $o == *$'\n0\n'* ]] && ok "break-glass password login + sudo -> uid 0" || bad "break-glass login/sudo: $(echo "$o" | grep -v '^$' | tail -2 | tr '\n' '|')"
echo "== $name: $pass ok, $fail FAIL"
exit $((fail > 0))
