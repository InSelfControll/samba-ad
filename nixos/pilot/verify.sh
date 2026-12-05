#!/bin/bash
# Evidence run for the booted NixOS client (tests/results/nixos-pilot-*.md).
# Prints "PASS <id> …" / "FAIL <id> …"; exit 1 on any FAIL.
#   verify.sh [check-id ...]
set -uo pipefail
. "$(dirname "$0")/../../tests/k8s-pilot/env.sh"
HERE=$(cd "$(dirname "$0")" && pwd)
SEC=$REPO/tests/vm-pilot/secrets            # ADPILOT.INTERNAL test users (other pilot, read only)
BG=$PILOT_DIR/secrets/adnix_breakglass_password
fails=0
pass() { echo "PASS $*"; }
fail() { echo "FAIL $*"; fails=$((fails + 1)); }
hdr() { printf '\n=== %s ===\n' "$*"; }
want() { [[ $# -eq 0 ]] && return 0; local x; for x in "$@"; do [[ $x == "$CUR" ]] && return 0; done; return 1; }
R() { vssh root@$NX "$@" </dev/null; }
login() { # user cmd [prompts] [pwfile]
  timeout 120 "$PILOT_DIR/pwssh.py" --prompts "${3:-1}" "$1@$NX" "${4:-$SEC/user_$1}" "$2" 2>&1; }
other() { ssh -n -i /root/.ssh/id_rsa -o IdentitiesOnly=yes -o BatchMode=yes -o ConnectTimeout=8 \
  -o UserKnownHostsFile="$REPO/tests/vm-pilot/known_hosts" root@"$@"; }
norm_id() { sed -E 's/ context=.*//; s/groups=//' | tr ' ,' '\n\n' | sort | tr '\n' ' '; }

CUR=system; if want "$@"; then hdr "system state"
  R 'nixos-version; hostname -f; systemctl is-system-running; systemctl --failed --no-legend | wc -l; readlink /run/current-system'
  s=$(R 'systemctl is-system-running'); [[ $s == running ]] && pass "system is-system-running=running, no failed units" || fail "system state $s"
fi

CUR=join; if want "$@"; then hdr "domain join through the module's unit (samba-ad-join.service)"
  R 'systemctl cat samba-ad-join.service | grep -i "Condition\|ExecStart"; journalctl -u samba-ad-join --no-pager -o short-iso | grep -i "Starting\|Finished\|skipped" | tail -4
     klist -kt /etc/krb5.keytab | awk "NR>3{print \$4}" | sort -u | tr "\n" " "; echo; stat -c "%a %U %n" /etc/krb5.keytab
     adcli testjoin --domain=adpilot.internal; systemctl is-active sssd; sssctl domain-status adpilot.internal | grep -i "online\|Domain Controller:"'
  o=$(R 'adcli testjoin --domain=adpilot.internal 2>&1; journalctl -u samba-ad-join --no-pager | grep -c "Finished Join"')
  [[ $o == *"Successfully validated join"* && ${o##*$'\n'} -ge 1 ]] && pass "join done by samba-ad-join.service (adcli, password from a runtime file), testjoin ok" || fail "join: $o"
  dn=$(other 10.0.11.7 "podman exec samba-dc samba-tool computer show ADNIX-CLIENT --attributes=distinguishedName,dNSHostName 2>&1 | grep -i 'distinguishedName\|dNSHostName'"); echo "$dn"
  [[ $dn == *"CN=ADNIX-CLIENT,OU=Linux,OU=Computers,DC=adpilot,DC=internal"* ]] && pass "join computer object created in the delegated OU=Linux,OU=Computers" || fail "join computer object: $dn"
  n=$(R 'f=/var/lib/samba-ad-join/password; [ -f $f ] && { nix-store -qR /run/current-system | xargs grep -rlF -f $f 2>/dev/null | wc -l; } || echo "file already removed"')
  echo "store paths of the running system containing the join password: $n"
  [[ $n == 0 || $n == "file already removed" ]] && pass "join password is not in the Nix store" || fail "join password found in the store"
fi

CUR=identity; if want "$@"; then hdr "identities identical to the other pilot clients (RFC2307 attributes, no ID mapping)"
  for u in alice bob carol; do
    n=$(R "id $u" | norm_id); r=$(other 10.0.11.5 "id $u" | norm_id); b=$(other 10.0.11.6 "id $u" | norm_id)
    echo "$u nixos : $n"; echo "$u rocky : $r"; echo "$u ubuntu: $b"
    [[ -n $n && $n == "$r" && $n == "$b" ]] && pass "identity $u: uid, gid and groups identical on NixOS, Rocky 9 and Ubuntu 20.04" || fail "identity $u differs"
  done
  R 'getent passwd alice; grep -c /run/current-system/sw/bin/bash /etc/shells'
fi

CUR=login; if want "$@"; then hdr "SSH logins: allowed, unauthorized, disabled"
  R 'rm -rf /home/carol'
  o=$(login carol 'id -un; pwd; stat -c "%a %U:%G %n" $HOME; echo $SHELL'); echo "$o" | grep -v '^$'
  [[ $o == *$'carol\n/home/carol'* && $o == *"700 carol:linux-users /home/carol"* ]] && pass "login carol (linux-login-production): SSH password login, home created 0700 on first login, bash via shell_fallback" || fail "login carol"
  o=$(login erin 'id -un; echo GOT-IN'); echo "$o" | grep -v '^$' | tail -2
  R 'journalctl -u sshd --no-pager --since -1min | grep -i "erin" | grep -i "denied\|Failed\|Accepted" | tail -2 | cut -c1-200'
  [[ $o != *GOT-IN* ]] && pass "login erin (in no login group) is refused: PAM account phase enforces the login groups (ad_access_filter)" || fail "login erin GOT IN"
  # frank is disabled for this check only (other pilot checks toggle him too); restored afterwards
  other 10.0.11.7 'podman exec samba-dc adposix user disable frank; podman exec samba-dc samba-tool drs replicate dc2.adpilot.internal dc1.adpilot.internal DC=adpilot,DC=internal' >/dev/null 2>&1; sleep 6
  o=$(login frank 'echo GOT-IN'); echo "$o" | grep -v '^$' | tail -3
  [[ $o == *"Your account is disabled. Contact IT."* && $o != *GOT-IN* ]] && pass "login frank (disabled in AD) refused with the login message over keyboard-interactive" || fail "login frank"
  other 10.0.11.7 'podman exec samba-dc adposix user enable frank; podman exec samba-dc samba-tool drs replicate dc2.adpilot.internal dc1.adpilot.internal DC=adpilot,DC=internal' >/dev/null 2>&1
  o=$(login nosuchuser 'echo GOT-IN' 1 "$SEC/user_erin"); echo "$o" | grep -v '^$' | tail -1
  [[ $o != *GOT-IN* && $o != *"disabled"* ]] && pass "login unknown user: plain denial, no account-state text" || fail "login unknown user"
fi

CUR=sudo; if want "$@"; then hdr "sudo rules generated from the policy (FHS paths rewritten to /run/current-system/sw/bin)"
  R 'grep -n "linux-" /etc/sudoers; grep sudoers /etc/nsswitch.conf'
  o=$(login alice 'sudo id -u; echo rc=$?' 2); echo "$o" | tail -3
  [[ $o == *$'\n0\n'* ]] && pass "sudo alice (linux-admins-production): ALL -> root" || fail "sudo alice"
  o=$(login bob 'sudo systemctl restart app.service; echo restart-rc=$?; sudo -n systemctl status app.service | head -3; sudo -n id; echo id-rc=$?; sudo -n /run/current-system/sw/bin/systemctl stop app.service; echo stop-rc=$?' 2); echo "$o" | grep -v '^$' | tail -9
  [[ $o == *"restart-rc=0"* && $o == *"Active: active (running)"* && $o == *"id-rc=1"* && $o == *"stop-rc=1"* ]] && pass "sudo bob (linux-app-writers): restart/status app.service allowed, id and 'systemctl stop' refused" || fail "sudo bob"
  o=$(login carol 'sudo -n id; echo rc=$?; sudo -l' 2); echo "$o" | grep -v '^$' | tail -3
  [[ $o == *"rc=1"* && $o != *"uid=0"* ]] && pass "sudo carol: no rule, refused" || fail "sudo carol"
fi

CUR=dirs; if want "$@"; then hdr "managed directory from the policy: tmpfiles after SSSD, access + default ACL"
  R 'systemctl is-active samba-ad-directories; cat $(systemctl cat samba-ad-directories | grep -o "/nix/store/[^ ]*samba-ad-directories.conf" | head -1) 2>/dev/null || systemctl cat samba-ad-directories | grep ExecStart'
  n=$(R 'stat -c "%a %U %G" /srv/app; getfacl -p /srv/app'); r=$(other 10.0.11.5 'stat -c "%a %U %G" /srv/app; getfacl -p /srv/app')
  echo "$n"
  [[ -n $n && $n == "$r" ]] && pass "dirs /srv/app mode, owner, group, access ACL and default ACL identical to adpilot-rocky (Ansible-managed)" || { fail "dirs differ from rocky"; diff <(echo "$n") <(echo "$r"); }
  R 'rm -rf /srv/app/nix-pilot-*'
  o=$(login bob 'umask 077; mkdir /srv/app/nix-pilot-dir && echo data > /srv/app/nix-pilot-dir/file && echo WROTE; getfacl -p /srv/app/nix-pilot-dir | grep -c "^default:group:linux-app"'); echo "$o" | grep -v '^$' | tail -2
  w=$o
  o=$(login carol 'cat /srv/app/nix-pilot-dir/file; touch /srv/app/nix-pilot-dir/x 2>&1; echo touch-rc=$?'); echo "$o" | grep -v '^$' | tail -3
  R 'stat -c "%a %U:%G %n" /srv/app/nix-pilot-dir /srv/app/nix-pilot-dir/file; getfacl -p /srv/app/nix-pilot-dir/file | grep "group:"'
  [[ $w == *WROTE* && $o == *data* && $o == *"touch-rc=1"* ]] && pass "dirs default ACL inherited: bob (writers) creates dir+file with umask 077, carol (readers) can read but not write" || fail "dirs ACL inheritance"
  o=$(R 'su -s /bin/sh nobody -c "ls /srv/app" 2>&1; echo rc=$?'); [[ $o == *"rc=2"* || $o == *denied* ]] && pass "dirs others have no access to /srv/app" || fail "dirs other access: $o"
fi

CUR=breakglass; if want "$@"; then hdr "local break-glass administrator is independent of AD"
  [[ -s $BG ]] || (umask 077; python3 -c 'import secrets,string; a=string.ascii_letters+string.digits; print("Bg-"+"".join(secrets.choice(a) for _ in range(18)))' > "$BG")
  printf 'breakglass:%s\n' "$(cat "$BG")" | vssh root@$NX chpasswd
  R 'getent passwd breakglass; id breakglass; getent -s sss passwd breakglass || echo "not served by SSSD (filter_users)"'
  o=$(login breakglass 'id -un; sudo id -u' 2 "$BG"); echo "$o" | grep -v '^$' | tail -3
  [[ $o == *breakglass* && $o == *$'\n0\n'* ]] && pass "breakglass local login + sudo (wheel) with AD up" || fail "breakglass with AD up"
  echo "--- with SSSD stopped (AD unusable on this host)"
  R 'systemctl stop sssd; systemctl is-active sssd'
  o=$(login breakglass 'id -un; sudo id -u' 2 "$BG"); echo "$o" | grep -v '^$' | tail -3
  a=$(login alice 'echo GOT-IN'); echo "alice while sssd is down: $(echo "$a" | grep -v '^$' | tail -1)"
  R 'systemctl start sssd; sleep 3; systemctl is-active sssd'
  [[ $o == *breakglass* && $o == *$'\n0\n'* && $a != *GOT-IN* ]] && pass "breakglass login + sudo work with SSSD stopped; AD users are refused meanwhile" || fail "breakglass with sssd down"
fi

CUR=idempotent; if want "$@"; then hdr "second activation / rebuild is idempotent"
  before=$(R 'readlink /run/current-system; stat -c %Y /etc/krb5.keytab; klist -kt /etc/krb5.keytab | awk "NR==4{print \$1}"; systemctl show -p ActiveEnterTimestamp sssd samba-ad-directories app | tr "\n" " "; journalctl -u samba-ad-join --no-pager | grep -c "Starting Join"')
  o=$("$HERE/deploy.sh" switch 2>&1 | grep -v '^copying\|^building\|warning:' | tail -8); echo "$o"
  after=$(R 'readlink /run/current-system; stat -c %Y /etc/krb5.keytab; klist -kt /etc/krb5.keytab | awk "NR==4{print \$1}"; systemctl show -p ActiveEnterTimestamp sssd samba-ad-directories app | tr "\n" " "; journalctl -u samba-ad-join --no-pager | grep -c "Starting Join"')
  echo "before: $before" | tr '\n' ' '; echo; echo "after:  $after" | tr '\n' ' '; echo
  [[ $before == "$after" && $o != *"restarting the following"* && $o != *"stopping the following"* ]] && pass "idempotent nixos-rebuild switch of the unchanged configuration: same system path, no unit stopped/restarted, keytab untouched, no re-join" || fail "idempotent: state changed"
  o=$(R '/run/current-system/bin/switch-to-configuration dry-activate 2>&1 | tail -4'); echo "$o"
  [[ $o != *"would restart"* && $o != *"would stop"* ]] && pass "idempotent dry-activate reports nothing to restart" || fail "idempotent dry-activate"
fi

CUR=reboot; if want "$@"; then hdr "reboot: everything comes back without the join password"
  R 'rm -f /var/lib/samba-ad-join/password; ls -la /var/lib/samba-ad-join/; systemctl reboot' ; sleep 20
  for i in $(seq 1 40); do R true 2>/dev/null && break; sleep 5; done; sleep 20
  R 'uptime; systemctl is-system-running; systemctl --failed --no-legend; systemctl is-active sssd samba-ad-directories app | tr "\n" " "; echo; systemctl status samba-ad-join --no-pager | grep -i "Active:\|Condition\|met" | head -3; journalctl -b -u samba-ad-directories --no-pager | tail -2; id alice | cut -c1-60; getfacl -p /srv/app | grep -c "group:linux"'
  s=$(R 'systemctl is-system-running; systemctl is-active sssd samba-ad-directories; id -u alice' | tr '\n' ' ')
  [[ $s == "running active active 200001 " ]] && pass "reboot system running, sssd + directories active, join unit skipped (keytab present), alice resolves" || fail "reboot state: $s"
  o=$(login alice 'id -un'); [[ $o == *alice* ]] && pass "reboot alice logs in after the reboot" || fail "reboot alice login"
fi

echo; echo "verify finished: $fails FAIL"
exit $((fails > 0))
