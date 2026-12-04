#!/bin/bash
# Unit tests for the macos_client role: renders the script templates with
# Ansible and runs them on THIS (Linux) machine against stub versions of the
# macOS tools (dsconfigad, dscl, dseditgroup, script, chmod/chown) that record
# their arguments. This checks the generated commands, their order, that the
# join password never appears in an argument, and idempotence.
# It does NOT show that macOS behaves as the role assumes: no Mac was available.
set -uo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
ANSIBLE_DIR=$(cd "$HERE/../../.." && pwd)
PLAYBOOK=${ANSIBLE_PLAYBOOK:-$ANSIBLE_DIR/../.venv/bin/ansible-playbook}
T=$(mktemp -d /tmp/macos-client-test.XXXXXX); trap '[ -n "${KEEP:-}" ] && echo "kept $T" || rm -rf "$T"' EXIT
PASS=0; FAIL=0
ok() { PASS=$((PASS+1)); echo "ok   $1"; }
bad() { FAIL=$((FAIL+1)); echo "FAIL $1"; }
check() { local name=$1; shift; if "$@" >/dev/null 2>&1; then ok "$name"; else bad "$name"; fi; }
has() { grep -qF -- "$2" "$1"; }
hasnt() { ! grep -qF -- "$2" "$1"; }

PW='S3cret "pass" $word'\''x'
printf '%s' "$PW" > "$T/join_password"
render() { # login-groups-json [method]
  (cd "$ANSIBLE_DIR" && ANSIBLE_CONFIG=$ANSIBLE_DIR/ansible.cfg "$PLAYBOOK" -i localhost, roles/macos_client/tests/render.yml \
    -e "out_dir=$T" -e "{\"test_login_groups\": $1}" -e "test_method=${2:-pty}" \
    -e "macos_computer_name=MAC01" -e "macos_sudoers_template=$ANSIBLE_DIR/roles/access_policy/templates/sudoers.j2" \
    -e "macos_state_dir=$T/state" -e "macos_sudoers_file=$T/sudoers.d/50-ad-access-policy" >"$T/render.log" 2>&1) || { cat "$T/render.log"; echo "render failed"; exit 1; }
  # safety: the rendered scripts must only ever write below the test directory
  if grep -l -e '/private/etc' -e '/var/db/adctl' "$T"/*.sh; then echo "rendered scripts point at system paths; refusing to run them"; exit 1; fi
}

# ---- stubs --------------------------------------------------------------------
B=$T/bin; mkdir -p "$B" "$T/od"
cat > "$B/dsconfigad" <<'S'
#!/bin/bash
# stub: state in $OD; logs argv (one line per call) to $OD/dsconfigad.log
echo "dsconfigad $*" >> "$OD/dsconfigad.log"
case "$1" in
  -show) [ -f "$OD/bound" ] && echo "Active Directory Domain          = $(cat "$OD/bound")"; cat "$OD/options" 2>/dev/null; exit 0 ;;
  -add) for a in "$@"; do [ "$a" = -password ] && havepw=1; done
        if [ -z "${havepw:-}" ]; then IFS= read -r pw; printf '%s' "$pw" | sha256sum | cut -d' ' -f1 > "$OD/pw.sha"; fi
        [ -f "$OD/fail_add" ] && { echo "dsconfigad: Invalid credentials supplied"; exit 1; }
        echo "$2" > "$OD/bound"; exit 0 ;;
  *) echo "options: $*" > "$OD/options"; exit 0 ;;
esac
S
cat > "$B/script" <<'S'
#!/bin/bash
# stub for BSD script(1): `script -q /dev/null cmd args...` runs cmd with our stdin
echo "script $1 $2 $3" >> "$OD/script.log"; shift 2; exec "$@"
S
cat > "$B/dscl" <<'S'
#!/bin/bash
echo "dscl $*" >> "$OD/dscl.log"
if [ "$1" = . ] && [ "$3" = /Groups/admin ]; then [ -f "$OD/no_admin" ] && echo "GroupMembership: root" || echo "GroupMembership: root localadmin"; exit 0; fi
if [ "$1" = . ] && [ "$4" = NestedGroups ]; then g=${3#/Groups/}; [ -f "$OD/nested.$g" ] && echo "NestedGroups: $(tr '\n' ' ' < "$OD/nested.$g")"; exit 0; fi
if [ "$1" = /Search ] && [ "$4" = GeneratedUID ]; then g=${3#/Groups/}; [ -f "$OD/missing.$g" ] && exit 1; echo "GeneratedUID: UUID-$g"; exit 0; fi
if [ "$1" = /Search ] && [ "$4" = UniqueID ]; then echo "UniqueID: 200000"; exit 0; fi
if [ "$1" = /Search ] && [ "$4" = PrimaryGroupID ]; then echo "PrimaryGroupID: 200000"; exit 0; fi
exit 1
S
cat > "$B/dseditgroup" <<'S'
#!/bin/bash
echo "dseditgroup $*" >> "$OD/dseditgroup.log"
op=$2; sacl=${!#}
case "$op" in
  read) [ -f "$OD/group.$sacl" ] ;;
  create) : > "$OD/group.$sacl"; : > "$OD/nested.$sacl" ;;
  edit) while [ $# -gt 0 ]; do case "$1" in -a) echo "UUID-$2" >> "$OD/nested.$sacl" ;; -d) grep -vx "UUID-$2" "$OD/nested.$sacl" > "$OD/n.tmp"; mv "$OD/n.tmp" "$OD/nested.$sacl" ;; esac; shift; done ;;
esac
S
cat > "$B/chown" <<'S'
#!/bin/bash
echo "chown $*" >> "$OD/chown.log"
S
cat > "$B/chmod" <<'S'
#!/bin/bash
# numeric modes go to the real chmod; ACL operations are recorded in $OD/acl.<cksum>
echo "chmod $*" >> "$OD/chmod.log"
case "$1" in
  +a) f=$OD/acl.$(printf '%s' "$3" | cksum | cut -d' ' -f1); echo "$2" >> "$f" ;;
  -a#) f=$OD/acl.$(printf '%s' "$3" | cksum | cut -d' ' -f1); sed -i "$(( $2 + 1 ))d" "$f" ;;
  *) /usr/bin/chmod "$@" ;;
esac
S
cat > "$B/lsacl" <<'S'
#!/bin/bash
# stub for `ls -lde PATH`: the ACL entries recorded by the chmod stub, numbered like macOS does
p=$1; f=$OD/acl.$(printf '%s' "$p" | cksum | cut -d' ' -f1)
echo "drwxrws---+ 2 root  linux-app-writers  64 Jan  1 00:00 $p"
[ -f "$f" ] && awk '{printf " %d: %s\n", NR-1, $0}' "$f"
exit 0
S
chmod +x "$B"/*
export OD=$T/od DSCONFIGAD=$B/dsconfigad DSCL=$B/dscl SCRIPT_BIN=$B/script DSEDITGROUP=$B/dseditgroup B64D="base64 -d" LS_ACL=$B/lsacl
export SUDOERS_OWNER="$(id -un):$(id -gn)" MACOS_STATE_DIR=$T/state SUDOERS_DEST=$T/sudoers.d/50-ad-access-policy
[ -x /usr/sbin/visudo ] && export VISUDO=/usr/sbin/visudo || export VISUDO=/bin/true
run() { PATH=$B:$PATH bash "$T/$1.sh" > "$T/$1.out" 2>&1; }

# ---- render + static checks ------------------------------------------------------
render '["linux-login-all","linux-login-production"]'
for s in bind access sudoers directories; do check "$s.sh is valid bash" bash -n "$T/$s.sh"; done
check "bind script does not contain the clear-text password" hasnt "$T/bind.sh" 'S3cret'
check "bind script maps uid/gid/ggid to the AD POSIX attributes" has "$T/bind.sh" '-uid uidNumber -gid gidNumber -ggid gidNumber'
check "bind script disables AD admin groups (-nogroups)" has "$T/bind.sh" '-nogroups'
check "bind script enables mobile accounts" has "$T/bind.sh" '-mobile enable -mobileconfirm disable'
check "computer OU is the full DN" has "$T/bind.sh" "OU_DN=OU=Macs,OU=Computers,DC=ad,DC=example,DC=com"

# ---- bind ----------------------------------------------------------------------
run bind; rc=$?
check "bind: first run succeeds" test "$rc" = 0
check "bind: reports the bind" has "$T/bind.out" 'CHANGED: bound to ad.example.com as MAC01 in OU=Macs,OU=Computers,DC=ad,DC=example,DC=com'
check "bind: dsconfigad -add argv" has "$OD/dsconfigad.log" 'dsconfigad -add ad.example.com -computer MAC01 -username svc-linux-join -ou OU=Macs,OU=Computers,DC=ad,DC=example,DC=com'
check "bind: no -password argument (pty method)" hasnt "$OD/dsconfigad.log" '-password'
check "bind: password never in any recorded argv" bash -c "! grep -rqF 'S3cret' '$OD'"
check "bind: the password reached dsconfigad on its terminal input unchanged" test "$(cat "$OD/pw.sha")" = "$(printf '%s' "$PW" | sha256sum | cut -d' ' -f1)"
check "bind: via script -q /dev/null (pseudo-terminal)" has "$OD/script.log" "script -q /dev/null $B/dsconfigad"
check "bind: options call" has "$OD/dsconfigad.log" 'dsconfigad -uid uidNumber -gid gidNumber -ggid gidNumber -mobile enable -mobileconfirm disable -localhome enable -useuncpath disable -shell /bin/zsh -alldomains disable -nogroups -passinterval 14'
: > "$OD/dsconfigad.log"
run bind
check "bind: second run changes nothing" bash -c "! grep -q '^CHANGED' '$T/bind.out' && grep -q 'OK: already bound to ad.example.com' '$T/bind.out'"
check "bind: second run does not call -add" hasnt "$OD/dsconfigad.log" 'dsconfigad -add'
echo other.example.org > "$OD/bound"; run bind; rc=$?
check "bind: refuses a Mac bound to another domain" bash -c "test $rc = 3 && grep -q 'bound to another domain' '$T/bind.out'"
rm -f "$OD/bound"; : > "$OD/fail_add"; run bind; rc=$?
check "bind: a failed join is an error and prints no password prompt text" bash -c "test $rc = 4 && grep -q 'ERROR: dsconfigad -add failed' '$T/bind.out'"
rm -f "$OD/fail_add"; : > "$OD/no_admin"; : > "$OD/dsconfigad.log"; run bind; rc=$?
check "bind: refuses without a local administrator (break-glass), before touching the directory config" bash -c "test $rc = 2 && ! test -s '$OD/dsconfigad.log'"
rm -f "$OD/no_admin" "$OD/bound"
render '["linux-login-all","linux-login-production"]' argv; : > "$OD/dsconfigad.log"; run bind
check "bind: argv method passes -password (documented exposure)" has "$OD/dsconfigad.log" '-password'
render '["linux-login-all","linux-login-production"]'

# ---- access groups ---------------------------------------------------------------
run access; rc=$?
check "access: first run succeeds" test "$rc" = 0
check "access: creates com.apple.access_ssh" has "$OD/dseditgroup.log" 'dseditgroup -o create -q -r Managed by adctl (access_policy login groups) com.apple.access_ssh'
check "access: local admin group is added first" bash -c "grep -n -- '-a ' '$OD/dseditgroup.log' | head -1 | grep -q -- '-a admin -t group com.apple.access_ssh'"
check "access: AD login groups nested into the SSH group" has "$OD/dseditgroup.log" 'dseditgroup -o edit -n /Local/Default -a linux-login-production -t group com.apple.access_ssh'
check "access: login window group gets localaccounts and the login groups" bash -c "grep -q -- '-a localaccounts -t group com.apple.access_loginwindow' '$OD/dseditgroup.log' && grep -q -- '-a linux-login-all -t group com.apple.access_loginwindow' '$OD/dseditgroup.log'"
: > "$OD/dseditgroup.log"; run access
check "access: second run changes nothing" bash -c "! grep -q '^CHANGED' '$T/access.out' && ! grep -q -- ' edit ' '$OD/dseditgroup.log'"
render '["linux-login-all"]'; : > "$OD/dseditgroup.log"; run access
check "access: a group that left the policy is removed" has "$OD/dseditgroup.log" 'dseditgroup -o edit -n /Local/Default -d linux-login-production -t group com.apple.access_ssh'
check "access: groups not added by the role are never removed" hasnt "$OD/dseditgroup.log" '-d admin'
render '["linux-login-all","linux-login-new"]'; : > "$OD/missing.linux-login-new"; : > "$OD/dseditgroup.log"; run access; rc=$?
check "access: an unresolvable group stops before any change" bash -c "test $rc = 4 && ! grep -q -- ' edit ' '$OD/dseditgroup.log'"
rm -f "$OD/missing.linux-login-new"

# ---- sudoers -----------------------------------------------------------------------
run sudoers; rc=$?
check "sudoers: installed" bash -c "test $rc = 0 && grep -q '^CHANGED: installed' '$T/sudoers.out'"
check "sudoers: same rule text as the Linux template" bash -c "grep -qx '%linux-admins-production ALL=(ALL) ALL' '$T/sudoers.d/50-ad-access-policy' && grep -qx '%linux-app-writers ALL=(root) /bin/launchctl list' '$T/sudoers.d/50-ad-access-policy'"
check "sudoers: mode 0440" test "$(stat -c %a "$T/sudoers.d/50-ad-access-policy")" = 440
run sudoers
check "sudoers: second run changes nothing" has "$T/sudoers.out" 'OK:'
cp "$T/sudoers.d/50-ad-access-policy" "$T/sudoers.keep"; echo '# older' > "$T/sudoers.d/50-ad-access-policy"
VISUDO=/bin/false run sudoers; rc=$?
check "sudoers: rules rejected by visudo are not installed" bash -c "test $rc = 3 && grep -qx '# older' '$T/sudoers.d/50-ad-access-policy'"

# ---- directories ---------------------------------------------------------------------
run directories; rc=$?
check "directories: first run succeeds" test "$rc" = 0
check "directories: created, never recursive" bash -c "test -d '$T/srv/app' && ! grep -q -- '-R' '$OD/chmod.log' '$OD/chown.log'"
check "directories: owner and group" has "$OD/chown.log" "chown root:linux-app-writers $T/srv/app"
check "directories: mode" has "$OD/chmod.log" "chmod 2770 $T/srv/app"
check "directories: rwx entry, inherited" has "$OD/chmod.log" "chmod +a group:linux-app-writers allow read,readattr,readextattr,readsecurity,write,append,delete_child,writeattr,writeextattr,execute,file_inherit,directory_inherit $T/srv/app"
check "directories: rx entry, inherited" has "$OD/chmod.log" "chmod +a group:linux-app-readers allow read,readattr,readextattr,readsecurity,execute,file_inherit,directory_inherit $T/srv/app"
check "directories: default_acl false = no inheritance flags" has "$OD/chmod.log" "chmod +a group:linux-app-readers allow read,readattr,readextattr,readsecurity $T/srv/plain"
: > "$OD/chmod.log"; : > "$OD/chown.log"; run directories
check "directories: second run changes nothing" bash -c "! grep -q '^CHANGED' '$T/directories.out' && ! test -s '$OD/chmod.log'"
echo "group:linux-app-readers allow write" >> "$OD/acl.$(printf '%s' "$T/srv/plain" | cksum | cut -d' ' -f1)"; run directories
check "directories: drift is repaired (old entries of the group removed, ours added once)" bash -c "grep -q 'CHANGED: $T/srv/plain' '$T/directories.out' && test \"\$(grep -c linux-app-readers '$OD/acl.'\$(printf '%s' '$T/srv/plain' | cksum | cut -d' ' -f1))\" = 1"

echo; echo "macos_client unit tests: $PASS passed, $FAIL failed (stubbed tools; no real macOS)"
(( FAIL == 0 ))
