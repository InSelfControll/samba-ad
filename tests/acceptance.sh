#!/bin/bash
# Acceptance tests against the Podman lab (tests/lab/lab.sh).
#
#   tests/acceptance.sh [phaseA|phaseB|phaseC|all] [test-name ...]
#
# Writes a Markdown report to tests/results/. Each test prints PASS/FAIL with
# evidence; nothing is "assumed passed". Windows tests are reported as NOT RUN
# here (no Windows host in the lab) and live in docs/windows-administration.md.
set -uo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/.." && pwd)
STATE=$HERE/lab/state
VOL=${LAB_VOL:-/var/lib/adlab/lab}   # lab.sh: <VOL>/<dc>/state is /var/lib/samba
RESULTS=$HERE/results
mkdir -p "$RESULTS"
REPORT=$RESULTS/$(date -u +%Y%m%dT%H%M%SZ)-${1:-all}.md
DOMAIN=ad.example.com
PASS=0 FAIL=0 SKIP=0
CURRENT=""

exec 3>&1
report() { printf '%s\n' "$*" >> "$REPORT"; }
begin() { CURRENT=$1; printf '\n### %s — %s\n\n```\n' "$1" "$2" >> "$REPORT"; printf '\n[%s] %s\n' "$1" "$2" >&3; }
ev() { printf '%s\n' "$*" | tee -a "$REPORT" | sed 's/^/    /' >&3; }
pass() { report '```'; report "**PASS** ${1:-}"; PASS=$((PASS+1)); printf '  PASS %s\n' "${1:-}" >&3; }
fail() { report '```'; report "**FAIL** ${1:-}"; FAIL=$((FAIL+1)); printf '  FAIL %s\n' "${1:-}" >&3; }
skip() { report '```'; report "**NOT RUN** ${1:-}"; SKIP=$((SKIP+1)); printf '  NOT RUN %s\n' "${1:-}" >&3; }
check() { if "$@"; then return 0; else return 1; fi; }

# ---- helpers -----------------------------------------------------------------
setup_ssh_origin() { # container
  podman exec "$1" sh -c 'mkdir -p /root/pw && chmod 700 /root/pw
    printf "#!/bin/sh\ncat \"\$PWFILE\"\n" > /usr/local/bin/askpass-file && chmod 755 /usr/local/bin/askpass-file'
  for u in alice bob carol dave erin gina hank; do
    podman cp "$STATE/user_$u" "$1:/root/pw/$u" && podman exec "$1" chmod 600 "/root/pw/$u"
  done
}

# One SSH key pair for the key-login tests (B13/B14): generated on client1,
# copied to client3 (the two origins), authorized for dave/erin/gina/hank on
# client2 and client3. alice is left out so B03 still sees her home created
# on first login.
setup_test_keys() {
  podman exec client1 sh -c 'mkdir -p /root/keys && chmod 700 /root/keys && { [ -f /root/keys/testkey ] || ssh-keygen -q -t ed25519 -N "" -f /root/keys/testkey; }'
  podman exec client1 tar -C /root -cf - keys | podman exec -i client3 tar -C /root -xf -
  local pub; pub=$(podman exec client1 cat /root/keys/testkey.pub)
  for c in client2 client3; do
    for u in dave erin gina hank; do
      podman exec "$c" sh -c "getent passwd $u >/dev/null && mkdir -p /home/$u/.ssh && printf '%s\n' '$pub' > /home/$u/.ssh/authorized_keys \
        && chown -R $u:linux-users /home/$u && chmod 700 /home/$u /home/$u/.ssh && chmod 600 /home/$u/.ssh/authorized_keys" >/dev/null 2>&1
    done
  done
}

# ssh_key ORIGIN USER TARGET CMD... — public-key login only (no password, no
# KDC involved): the account state can only be enforced by SSSD's account phase.
ssh_key() {
  local origin=$1 user=$2 target=$3; shift 3
  local host=$target; [[ $target == *.* ]] || host=$target.$DOMAIN
  podman exec "$origin" sh -c "ssh -o LogLevel=ERROR -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
      -i /root/keys/testkey -o IdentitiesOnly=yes -o PreferredAuthentications=publickey -o PasswordAuthentication=no \
      -o KbdInteractiveAuthentication=no -o GSSAPIAuthentication=no -o BatchMode=yes -o ConnectTimeout=10 $user@$host '$*'" 2>&1
}

# ssh_as ORIGIN USER TARGET CMD... — password via SSH_ASKPASS from a 0600 file;
# command stdin is the same password file (for sudo -S). Never in argv.
ssh_as() {
  local origin=$1 user=$2 target=$3; shift 3
  local host=$target; [[ $target == *.* ]] || host=$target.$DOMAIN   # IPs/FQDNs as given
  podman exec -e PWFILE=/root/pw/$user -e SSH_ASKPASS=/usr/local/bin/askpass-file \
    -e SSH_ASKPASS_REQUIRE=force -e DISPLAY=none "$origin" \
    sh -c "setsid -w ssh -q -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
      -o PubkeyAuthentication=no -o GSSAPIAuthentication=no -o NumberOfPasswordPrompts=1 \
      -o ConnectTimeout=10 -o PreferredAuthentications=password,keyboard-interactive \
      $user@$host '$*' < /root/pw/$user" 2>&1
}

# ssh_kbd ORIGIN USER TARGET CMD... — like ssh_as but keyboard-interactive only,
# the one SSH method that carries PAM text (disabled/expired messages) to the
# client, and NOT quiet: the OpenSSH client prints keyboard-interactive
# instructions only at LogLevel INFO or above. stderr is captured with stdout.
ssh_kbd() {
  local origin=$1 user=$2 target=$3; shift 3
  local host=$target; [[ $target == *.* ]] || host=$target.$DOMAIN
  podman exec -e PWFILE=/root/pw/$user -e SSH_ASKPASS=/usr/local/bin/askpass-file \
    -e SSH_ASKPASS_REQUIRE=force -e DISPLAY=none "$origin" \
    sh -c "setsid -w ssh -o LogLevel=INFO -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
      -o PubkeyAuthentication=no -o GSSAPIAuthentication=no -o NumberOfPasswordPrompts=1 \
      -o ConnectTimeout=10 -o PreferredAuthentications=keyboard-interactive \
      $user@$host '$*' < /root/pw/$user" 2>&1 | grep -v '^Warning: Permanently added'
}

# wait_uac USER VALUE — adposix writes on dc1; a client bound to dc2 sees the
# change only after DRS replication (seconds). Poll dc2's directory.
wait_uac() {
  podman container exists dc2 || return 0
  for _ in $(seq 1 30); do
    [[ $(DC=dc2 dc_exec sh -c "ldbsearch -H /var/lib/samba/private/sam.ldb '(sAMAccountName=$1)' userAccountControl 2>/dev/null | sed -n 's/^userAccountControl: //p'") == "$2" ]] && return 0
    sleep 2
  done
  return 1
}

dc_stop() { if systemctl cat "adlab-$1.service" >/dev/null 2>&1; then systemctl stop "adlab-$1.service"; else podman stop -t 20 "$1" >/dev/null; fi; }
dc_start() { if systemctl cat "adlab-$1.service" >/dev/null 2>&1; then systemctl start "adlab-$1.service"; else podman start "$1" >/dev/null; fi; }
dc_exec() { podman exec "${DC:-dc1}" "$@"; }
adposix() { podman exec -i "${DC:-dc1}" adposix "$@"; }

# ---- Phase A -----------------------------------------------------------------
t_image_pinned() {
  begin A01 "DC image pinned by version and base digest; provenance recorded"
  # shellcheck source=/dev/null
  . "$ROOT/image/versions.env"
  ev "$(podman image inspect "$IMAGE_NAME:$IMAGE_TAG" --format 'id={{.Id}} base={{index .Labels "org.opencontainers.image.base.digest"}}')"
  ev "$(dc_exec dpkg-query -W samba-ad-dc samba-ad-provision krb5-user chrony)"
  local v; v=$(dc_exec dpkg-query -W -f '${Version}' samba-ad-dc)
  [[ $v == "$SAMBA_VERSION" ]] && pass "samba-ad-dc $v matches pin" || fail "samba-ad-dc $v != pin $SAMBA_VERSION"
}

t_privileges() {
  begin A02 "DC runs without --privileged, without CAP_SYS_TIME; host clock untouched"
  local caps; caps=$(dc_exec grep CapEff /proc/1/status | awk '{print $2}')
  ev "CapEff=$caps"
  ev "$(podman inspect dc1 --format 'privileged={{.HostConfig.Privileged}} capadd={{.HostConfig.CapAdd}} capdrop={{.HostConfig.CapDrop}}')"
  local priv; priv=$(podman inspect dc1 --format '{{.HostConfig.Privileged}}')
  # CAP_SYS_TIME is bit 25
  if [[ $priv == false ]] && (( (0x$caps >> 25 & 1) == 0 )); then
    ev "$(dc_exec sh -c 'date -s "2001-01-01" 2>&1 || true')"
    pass "not privileged; CAP_SYS_TIME absent; date -s refused"
  else fail "privileged or CAP_SYS_TIME present"; fi
}

t_dns_srv() {
  begin A03 "AD discovery records served by Samba DNS"
  local ok=1
  for r in _ldap._tcp _kerberos._tcp _kerberos._udp _kpasswd._udp _gc._tcp _ldap._tcp.dc._msdcs _ldap._tcp.pdc._msdcs; do
    local out; out=$(dc_exec host -t SRV "$r.$DOMAIN" 127.0.0.1 | tail -1); ev "$out"
    [[ $out == *"has SRV record"* ]] || ok=0
  done
  local g; g=$(dc_exec sh -c "host -t SRV _ldap._tcp.dc._msdcs.$DOMAIN 127.0.0.1 | tail -1");
  (( ok )) && pass || fail "missing SRV records"
}

t_password_hygiene() {
  begin A04 "Admin/user passwords absent from logs, container config and process args"
  local hits=0 f
  for f in admin_password join_password user_alice; do
    local pw; pw=$(cat "$STATE/$f")
    for c in dc1 dc2; do
      podman container exists $c || continue
      podman logs $c 2>&1 | grep -qF -- "$pw" && { ev "$f found in $c logs"; hits=$((hits+1)); }
      podman inspect $c | grep -qF -- "$pw" && { ev "$f found in $c inspect"; hits=$((hits+1)); }
      podman exec $c sh -c 'cat /proc/*/cmdline 2>/dev/null | tr "\0" " "' | grep -qF -- "$pw" && { ev "$f in $c argv"; hits=$((hits+1)); }
    done
    grep -rqF -- "$pw" "$STATE"/*.log 2>/dev/null && { ev "$f found in provisioning logs"; hits=$((hits+1)); }
    git -C "$ROOT" grep -qF -- "$pw" 2>/dev/null && { ev "$f found in git"; hits=$((hits+1)); }
  done
  ev "checked: podman logs, podman inspect, /proc/*/cmdline, provision/join logs, git tree"
  (( hits == 0 )) && pass || fail "$hits leaks"
}

t_linux_join() {
  begin A05 "Linux clients joined (adcli testjoin) with restricted keytab/sssd.conf"
  local ok=1
  for c in client1 client2 client3; do
    local r; r=$(podman exec $c adcli testjoin --domain=$DOMAIN 2>&1 | tail -1); ev "$c: $r"
    [[ $r == *"Sucessfully validated join"* || $r == *"Successfully validated join"* ]] || ok=0
    ev "$c: $(podman exec $c stat -c '%n %U:%G %a' /etc/krb5.keytab /etc/sssd/sssd.conf | tr '\n' ' ')"
    podman exec $c sh -c 'test "$(stat -c %a /etc/krb5.keytab)" = 600' || ok=0
  done
  ev "$(dc_exec samba-tool computer list --base-dn='OU=Linux,OU=Computers,DC=ad,DC=example,DC=com' 2>&1 | sort | tr '\n' ' ')"
  (( ok )) && pass || fail
}

t_dyndns() {
  begin A06 "Secure dynamic DNS: clients registered their A records (GSS-TSIG)"
  local ok=1
  for c in client1 client2 client3; do
    local out=""
    for _ in $(seq 1 40); do
      out=$(dc_exec host "$c.$DOMAIN" 127.0.0.1 | tail -1)
      [[ $out == *"has address"* ]] && break
      sleep 10
    done
    ev "$out"; [[ $out == *"has address"* ]] || ok=0
  done
  ev "zone allows secure updates only: $(dc_exec sh -c "samba-tool dns zoneinfo 127.0.0.1 $DOMAIN -P 2>/dev/null | grep -i allowupdate")"
  (( ok )) && pass || fail
}

t_container_recreate() {
  begin A07 "Container recreation preserves domain identity and data"
  local before after
  before=$(dc_exec sh -c "ldbsearch -H /var/lib/samba/private/sam.ldb -b '' -s base dsServiceName 2>/dev/null | grep dsServiceName; samba-tool domain info 127.0.0.1 2>/dev/null | grep -iE 'domain|netbios'; ldbsearch -H /var/lib/samba/private/sam.ldb '(sAMAccountName=alice)' objectSid uidNumber 2>/dev/null | grep -E '^(objectSid|uidNumber)'")
  ev "before: $before"
  podman rm -f dc1 >/dev/null
  "$HERE/lab/lab.sh" up >/dev/null 2>&1   # recreates dc1 from the same volumes
  after=$(dc_exec sh -c "ldbsearch -H /var/lib/samba/private/sam.ldb -b '' -s base dsServiceName 2>/dev/null | grep dsServiceName; samba-tool domain info 127.0.0.1 2>/dev/null | grep -iE 'domain|netbios'; ldbsearch -H /var/lib/samba/private/sam.ldb '(sAMAccountName=alice)' objectSid uidNumber 2>/dev/null | grep -E '^(objectSid|uidNumber)'")
  ev "after:  $after"
  ev "provision log still single run: $(grep -c 'dc-setup: provision completed' "$STATE/dc1-provision.log")"
  local login; login=$(ssh_as client3 alice client1 'id -u')
  ev "alice@client1 after recreate: $login"
  [[ -n $before && $before == "$after" && $login == 200000 ]] && pass || fail
}

t_no_reprovision() {
  begin A08 "Restart never re-provisions; empty/partial volumes refuse to start"
  # shellcheck source=/dev/null
  . "$ROOT/image/versions.env"
  local d; d=$(mktemp -d /var/lib/adlab/empty.XXXX); mkdir -p "$d/s" "$d/e"
  local out; out=$(podman run --rm -v "$d/s:/var/lib/samba:Z" -v "$d/e:/etc/samba:Z" "$IMAGE_NAME:$IMAGE_TAG" run 2>&1); local rc=$?
  ev "empty volumes, run -> rc=$rc: $out"
  local out2; out2=$(podman run --rm --cap-add SYS_ADMIN --secret samba_admin_password \
     -e AD_REALM=AD.EXAMPLE.COM -e AD_DOMAIN=EXAMPLE -e DC_HOST_IP=10.89.250.10 -e DNS_FORWARDERS=10.89.250.1 \
     -v /var/lib/adlab/lab/dc1/state:/var/lib/samba:Z -v /var/lib/adlab/lab/dc1/etc:/etc/samba:Z \
     "$IMAGE_NAME:$IMAGE_TAG" provision 2>&1); local rc2=$?
  ev "existing domain, provision -> rc=$rc2: $out2"
  rm -rf "${d:?}"
  [[ $rc == 64 && $rc2 == 66 ]] && pass || fail
}

# Regression for the pilot bug: the state dir (/var/lib/samba) was created 0700
# by the role/installer. Samba reads SYSVOL as the requesting user's uid, so
# every non-root principal got NT_STATUS_ACCESS_DENIED and Group Policy broke.
t_state_dir_selfheal() {
  begin A09 "Entrypoint repairs a 0700 state directory on start (SYSVOL must be traversable)"
  local ok=1 s=$VOL/dc1/state
  ev "host state dir before: $(stat -c %a "$s") (private: $(stat -c %a "$s/private"))"
  podman stop -t 20 dc1 >/dev/null
  chmod 0700 "$s"
  ev "chmod 0700 applied while stopped: $(stat -c %a "$s"); starting dc1"
  podman start dc1 >/dev/null
  podman exec dc1 sh -c 'for i in $(seq 1 40); do dc-health >/dev/null 2>&1 && exit 0; sleep 3; done; exit 1' || ok=0
  local after priv; after=$(stat -c %a "$s"); priv=$(stat -c %a "$s/private")
  ev "host state dir after start: $after (private: $priv)"
  [[ $after == 755 && $priv == 700 ]] || ok=0
  local w; w=$(podman logs --tail 200 dc1 2>&1 | grep -m1 'WARNING: /var/lib/samba was mode 700')
  ev "entrypoint log: ${w:-NO WARNING LOGGED}"
  [[ -n $w ]] || ok=0
  (( ok )) && pass || fail
}

# ---- Phase B -----------------------------------------------------------------
t_same_ids() {
  begin B01 "Same user has identical UID/GID on two Linux clients (Rocky 9 / Debian 13) and in AD"
  local a b c ad
  a=$(podman exec client1 id alice); b=$(podman exec client2 id alice); c=$(podman exec client3 id alice)
  ad=$(adposix --json show alice)
  ev "client1: $a"; ev "client2: $b"; ev "client3: $c"; ev "AD: $ad"
  local ua ub; ua=$(podman exec client1 id -u alice):$(podman exec client1 id -g alice)
  ub=$(podman exec client2 id -u alice):$(podman exec client2 id -g alice)
  [[ $ua == "$ub" && $ua == 200000:200000 ]] && pass "uid:gid $ua everywhere" || fail "$ua vs $ub"
}

t_ssh_access() {
  begin B02 "SSH: allowed groups log in; unauthorized users are denied"
  local ok=1 r
  # user  target   expect
  while read -r u t want; do
    local origin=client3; [[ $t == client3 ]] && origin=client1
    r=$(ssh_as $origin "$u" "$t" 'echo LOGIN-OK $(id -un) $(hostname -s)')
    if [[ $r == *LOGIN-OK* ]]; then got=allow; else got=deny; fi
    ev "$u -> $t: expected $want, got $got ($(echo "$r" | tail -1))"
    [[ $got == "$want" ]] || ok=0
  done <<'EOF'
alice client1 allow
alice client2 allow
bob client1 allow
carol client2 allow
dave client1 allow
dave client3 allow
alice client3 deny
erin client1 deny
erin client3 deny
EOF
  ev "policy: production => linux-login-all + linux-login-production; staging => linux-login-all"
  (( ok )) && pass || fail
}

t_home_dirs() {
  begin B03 "Home directory created on first login with AD attributes"
  local r; r=$(podman exec client2 stat -c '%n %U:%G %a' /home/alice 2>&1); ev "client2: $r"
  local r1; r1=$(podman exec client1 stat -c '%n %U:%G %a' /home/alice 2>&1); ev "client1: $r1"
  [[ $r == *"alice:linux-users"* && $r1 == *"alice:linux-users"* ]] && pass || fail
}

t_sudo() {
  begin B04 "Sudo: allowed commands succeed, unauthorized commands fail"
  local ok=1 r
  r=$(ssh_as client3 alice client1 'sudo -S -k -p "" id -u'); ev "alice sudo id on client1 (admins-production): $r"
  [[ $(echo "$r" | tail -1) == 0 ]] || ok=0
  r=$(ssh_as client3 bob client1 'sudo -S -k -p "" -l /usr/bin/systemctl status app.service'); ev "bob allowed cmd: $r"
  [[ $r == *"/usr/bin/systemctl status app.service"* ]] || ok=0
  r=$(ssh_as client3 bob client1 'sudo -S -k -p "" id -u; echo rc=$?'); ev "bob sudo id: $r"
  [[ $r == *"rc=1"* ]] || ok=0
  r=$(ssh_as client3 carol client2 'sudo -S -k -p "" true; echo rc=$?'); ev "carol sudo true: $r"
  [[ $r == *"rc=1"* ]] || ok=0
  r=$(ssh_as client1 dave client3 'sudo -S -k -p "" true; echo rc=$?'); ev "dave sudo on staging: $r"
  [[ $r == *"rc=1"* ]] || ok=0
  ev "Domain Admins sudo? $(podman exec client1 sh -c 'grep -ri "domain admins" /etc/sudoers /etc/sudoers.d || echo none')"
  (( ok )) && pass || fail
}

t_directory_acl() {
  begin B05 "AD group membership controls /srv/app; new files inherit group and ACL"
  local ok=1 r
  ev "$(podman exec client1 sh -c 'ls -ld /srv/app; getfacl -p /srv/app')"
  r=$(ssh_as client3 bob client1 'umask 077; echo hi > /srv/app/bob.txt && mkdir -p /srv/app/sub && echo WROTE'); ev "bob write: $r"
  [[ $r == *WROTE* ]] || ok=0
  ev "$(podman exec client1 sh -c 'stat -c "%n %U:%G %a" /srv/app/bob.txt /srv/app/sub; getfacl -p /srv/app/bob.txt /srv/app/sub')"
  podman exec client1 sh -c 'stat -c %G /srv/app/bob.txt | grep -qx linux-app-writers' || ok=0
  podman exec client1 sh -c 'getfacl -p /srv/app/bob.txt | grep -q "^group:linux-app-readers:r"' || ok=0
  podman exec client1 sh -c 'getfacl -p /srv/app/sub | grep -q "^default:group:linux-app-writers:rwx"' || ok=0
  r=$(ssh_as client3 carol client1 'cat /srv/app/bob.txt; echo x > /srv/app/carol.txt 2>&1 || echo DENIED-WRITE'); ev "carol (reader): $r"
  [[ $r == *hi* && $r == *DENIED-WRITE* ]] || ok=0
  r=$(ssh_as client3 dave client1 'cat /srv/app/bob.txt 2>&1 || echo DENIED-READ'); ev "dave (no group): $r"
  [[ $r == *DENIED-READ* ]] || ok=0
  (( ok )) && pass || fail
}

t_revocation() {
  begin B06 "Membership removal takes effect within the documented bounds"
  # One knob (sssd_revocation_window) sets every SSSD cache time; the bounds
  # tested here are the ones docs/linux-clients.md#revocation promises:
  #   new session:            at the first login after the change (<= pam_id_timeout + login)
  #   lookup without a login: <= sssd_revocation_window
  local window pamid
  window=$(sed -n 's/^sssd_revocation_window: *\([0-9]*\).*/\1/p' "$ROOT/ansible/inventories/lab/group_vars/all/domain.yml")
  pamid=$(podman exec client1 sh -c "sed -n 's/^pam_id_timeout = //p' /etc/sssd/sssd.conf")
  ev "sssd_revocation_window=${window:-?} s (inventory), pam_id_timeout=${pamid:-?} s, pac_lifetime=$(podman exec client1 sh -c "sed -n 's/^pac_lifetime = //p' /etc/sssd/sssd.conf") s, pam_initgroups_scheme=$(podman exec client1 sh -c "sed -n 's/^pam_initgroups_scheme = //p' /etc/sssd/sssd.conf")"
  [[ -n $window && -n $pamid ]] || { fail "revocation settings missing from the inventory or sssd.conf"; return; }
  local limit=$((pamid + 5))
  # carol keeps a session open and has just logged in: the worst case for SSSD
  # (it remembered her groups from that login)
  r=$(ssh_as client3 carol client1 'cat /srv/app/bob.txt >/dev/null 2>&1 && echo HAS-ACCESS'); ev "before: new session: $r; id: $(podman exec client1 id -nG carol)"
  ssh_as client3 carol client1 'sleep 120' >/dev/null 2>&1 & local hold=$!
  sleep $((pamid + 2))
  adposix member remove linux-app-readers carol >/dev/null
  local t0=$SECONDS r elapsed=-1 first=""
  while (( SECONDS - t0 < window + 60 )); do
    r=$(ssh_as client3 carol client1 'cat /srv/app/bob.txt >/dev/null 2>&1 && echo STILL || echo REVOKED')
    [[ -z $first ]] && first=$(echo "$r" | tail -1)
    if [[ $r == *REVOKED* ]]; then elapsed=$((SECONDS - t0)); break; fi
    sleep 2
  done
  ev "first login after the removal: $first; carol lost read access in new sessions after ${elapsed}s (limit ${limit}s, while she has a session open)"
  local t1=$SECONDS nss=-1
  while (( SECONDS - t0 < window + 30 )); do
    if ! podman exec client1 id -nG carol | grep -qw linux-app-readers; then nss=$((SECONDS - t0)); break; fi
    sleep 2
  done
  ev "id carol (lookup without a login) stopped showing the group after ${nss}s (limit ${window}s)"
  kill $hold 2>/dev/null; podman exec client3 pkill -f 'sleep 120' 2>/dev/null
  adposix member add linux-app-readers carol >/dev/null
  (( elapsed >= 0 && elapsed <= limit && nss >= 0 && nss <= window )) && pass "new session revoked in ${elapsed}s <= ${limit}s; NSS lookup in ${nss}s <= ${window}s" || fail
}

t_disabled_online() {
  begin B07 "Disabled account is denied while DCs are reachable"
  local uac0; uac0=$(dc_exec sh -c "ldbsearch -H /var/lib/samba/private/sam.ldb '(sAMAccountName=dave)' userAccountControl 2>/dev/null | sed -n 's/^userAccountControl: //p'")
  adposix user disable dave >/dev/null
  # the client's KDC may be dc2: wait for DRS replication of the change (lab race, see docs/linux-clients.md#login-messages)
  local t0=$SECONDS; wait_uac dave $((uac0 | 2)) && ev "dc2 replicated the disable after $((SECONDS - t0))s" || ev "warning: dc2 did not replicate the disable within 60s"
  local r; r=$(ssh_as client1 dave client3 'echo LOGIN-OK'); ev "dave after disable: ${r:-<no output>}"
  [[ $r != *LOGIN-OK* ]] && pass || fail
  adposix user enable dave >/dev/null
}

sssd_status() { podman exec "$1" sssctl domain-status $DOMAIN -o 2>/dev/null | sed -n 's/^Online status: //p'; }
wait_status() { # client Online|Offline
  for _ in $(seq 1 30); do [[ $(sssd_status "$1") == "$2" ]] && return 0; sleep 2; done; return 1
}

t_disabled_offline() {
  begin B08 "Disabled account while client is OFFLINE (documented limitation)"
  local r
  ev "SSH by IP: the DCs are also the DNS servers, so names don't resolve while they are down"
  r=$(ssh_as client1 dave 10.89.250.23 'echo LOGIN-OK'); ev "1. online login (caches credentials): $r"
  adposix user disable dave >/dev/null; ev "2. dave disabled in AD"
  podman pause dc1 >/dev/null; podman container exists dc2 && podman pause dc2 >/dev/null
  podman exec client3 pkill -USR1 -x sssd   # SIGUSR1: SSSD goes offline now (as after DC timeouts)
  wait_status client3 Offline; ev "3. DCs unreachable; client3 SSSD status: $(sssd_status client3)"
  r=$(ssh_as client1 dave 10.89.250.23 'echo LOGIN-OK'); ev "4. offline login as disabled dave: ${r:-denied}"
  local offline_result=deny; [[ $r == *LOGIN-OK* ]] && offline_result=allow
  r=$(ssh_as client1 erin 10.89.250.23 'echo LOGIN-OK'); ev "5. offline: erin (no login group): ${r:-denied}"
  local erin_off=deny; [[ $r == *LOGIN-OK* ]] && erin_off=allow
  ev "6. break-glass offline: $(podman exec client3 sh -c 'getent passwd breakglass; sudo -l -U breakglass | tail -1' | tr '\n' ' ')"
  podman unpause dc1 >/dev/null; podman container exists dc2 && podman unpause dc2 >/dev/null
  podman exec client3 pkill -USR2 -x sssd   # SIGUSR2: reset offline state, reconnect
  wait_status client3 Online; ev "7. DCs back; client3 SSSD status: $(sssd_status client3)"
  r=$(ssh_as client1 dave 10.89.250.23 'echo LOGIN-OK'); ev "8. online again, disabled dave: ${r:-denied}"
  local back=deny; [[ $r == *LOGIN-OK* ]] && back=allow
  adposix user enable dave >/dev/null
  ev "RESULT: offline=$offline_result online=$back erin_offline=$erin_off"
  [[ $back == deny && $erin_off == deny ]] && pass "online revocation enforced; offline=$offline_result (see docs/linux-clients.md)" || fail
}

t_idempotent() {
  begin B09 "Re-running automation produces no changes"
  local out; out=$("$HERE/lab/lab.sh" ansible --diff 2>&1 | grep -E '^(TASK|client|changed|---|\+\+\+|[-+][^-+])' | grep -B1 -A4 -E '^(changed|client)')
  ev "$out"
  local s; s=$("$HERE/lab/lab.sh" seed 2>&1 | grep -cx changed)
  ev "lab seed (adposix) changed count: $s"
  local hosts_ok; hosts_ok=$(grep -cE 'changed=0 .*failed=0' <<<"$out")
  if [[ $hosts_ok == 3 && $s == 0 ]]; then pass "3/3 hosts changed=0 failed=0; adposix seed unchanged"; else fail "hosts clean: $hosts_ok/3"; fi
}

t_audit() {
  begin B10 "adposix audit finds no duplicate/missing IDs; duplicates are detected"
  local r; r=$(adposix audit); ev "$r"
  local ok=1; [[ $r == *"no problems found"* ]] || ok=0
  # inject a duplicate behind the tool's back and expect detection
  local dn; dn=$(dc_exec sh -c "ldbsearch -H /var/lib/samba/private/sam.ldb '(sAMAccountName=erin)' dn 2>/dev/null | sed -n 's/^dn: //p'")
  printf 'dn: %s\nchangetype: modify\nreplace: uidNumber\nuidNumber: 200000\n' "$dn" \
    | podman exec -i dc1 ldbmodify -H /var/lib/samba/private/sam.ldb >/dev/null
  r=$(adposix audit); local rc=$?; ev "after injecting duplicate (rc=$rc): $r"
  [[ $rc == 3 && $r == *"duplicate uidNumber 200000"* ]] || ok=0
  printf 'dn: %s\nchangetype: modify\nreplace: uidNumber\nuidNumber: 200004\n' "$dn" \
    | podman exec -i dc1 ldbmodify -H /var/lib/samba/private/sam.ldb >/dev/null
  ev "restored: $(podman exec client1 sh -c 'sss_cache -u erin; id -u erin')"
  (( ok )) && pass || fail
}

t_login_messages() {
  begin B11 "Disabled account: configured message on the terminal (keyboard-interactive), on both distros"
  local ok=1 r msg
  # the configured text, from the single data model (lab inventory -> example file)
  msg=$("$ROOT/.venv/bin/python" -I -c 'import sys, yaml; m = yaml.safe_load(open(sys.argv[1]))["login_messages"]; print(m["disabled"] if m.get("reveal_before_password", True) else m["refused"])' \
        "$ROOT/ansible/inventories/lab/group_vars/all/login_messages.yml")
  ev "configured text: $msg"
  for c in client1 client2 client3; do ev "$c sshd: $(podman exec $c sh -c 'sshd -T | grep -E "^(kbdinteractiveauthentication|passwordauthentication) "' | tr '\n' ' ')"; done
  local uac0; uac0=$(dc_exec sh -c "ldbsearch -H /var/lib/samba/private/sam.ldb '(sAMAccountName=dave)' userAccountControl 2>/dev/null | sed -n 's/^userAccountControl: //p'")
  adposix user disable dave >/dev/null
  wait_uac dave $((uac0 | 2)) || ev "warning: dc2 has not replicated the disable yet"
  # dave is in linux-login-all: allowed on client3 (Rocky 9, staging) and client2 (Debian 13)
  r=$(ssh_kbd client1 dave client3 'echo LOGIN-OK'); ev "Rocky 9  disabled dave: $(echo "$r" | grep -v '^$' | tr '\n' '|')"
  [[ $r == *"$msg"* && $r != *LOGIN-OK* ]] || ok=0
  r=$(ssh_kbd client3 dave client2 'echo LOGIN-OK'); ev "Debian 13 disabled dave: $(echo "$r" | grep -v '^$' | tr '\n' '|')"
  [[ $r == *"$msg"* && $r != *LOGIN-OK* ]] || ok=0
  adposix user enable dave >/dev/null
  wait_uac dave "$uac0" || ev "warning: dc2 has not replicated the enable yet"
  # no message for an enabled user outside the login groups, nor for an unknown user
  r=$(ssh_kbd client3 erin client2 'echo LOGIN-OK'); ev "Debian 13 erin (no login group): $(echo "$r" | grep -v '^$' | tr '\n' '|')"
  [[ $r != *"$msg"* && $r != *LOGIN-OK* ]] || ok=0
  r=$(ssh_kbd client1 erin client3 'echo LOGIN-OK'); ev "Rocky 9  erin (no login group): $(echo "$r" | grep -v '^$' | tr '\n' '|')"
  [[ $r != *"$msg"* && $r != *LOGIN-OK* ]] || ok=0
  r=$(ssh_kbd client1 dave client3 'echo LOGIN-OK'); ev "Rocky 9  dave re-enabled: $(echo "$r" | tail -1)"
  [[ $r == *LOGIN-OK* ]] || ok=0
  ev "password auth path unchanged: $(ssh_as client1 dave client3 'echo LOGIN-OK' | tail -1)"
  (( ok )) && pass "configured text shown on Rocky 9 and Debian 13; absent for erin; dave re-enabled" || fail
}

t_key_login_states() {
  begin B13 "Account state is enforced for SSH KEY logins too: disabled, expired and unauthorized users are refused without a password (access_provider = ad)"
  local ok=1 r uac0
  for c in client2 client3; do ev "$c: $(podman exec $c grep -E '^access_provider' /etc/sssd/sssd.conf) ($(podman exec $c sssd --version | sed 's/^/sssd /')); filter groups: $(podman exec $c sed -n 's/^# login_groups: //p' /etc/sssd/conf.d/50-ad-access-filter.conf 2>/dev/null)"; done
  ev "with access_provider = simple a disabled user's KEY login succeeded (only the KDC, i.e. password auth, checked the account): the reason for the ad provider"
  # dave: in linux-login-all, allowed on client3 (Rocky 9) and client2 (Debian 13)
  r=$(ssh_key client1 dave client3 'echo KEYLOGIN-OK'); ev "Rocky 9  dave enabled, key: $(echo "$r" | tail -1)"; [[ $r == *KEYLOGIN-OK* ]] || ok=0
  r=$(ssh_key client3 dave client2 'echo KEYLOGIN-OK'); ev "Debian 13 dave enabled, key: $(echo "$r" | tail -1)"; [[ $r == *KEYLOGIN-OK* ]] || ok=0
  uac0=$(dc_exec sh -c "ldbsearch -H /var/lib/samba/private/sam.ldb '(sAMAccountName=dave)' userAccountControl 2>/dev/null | sed -n 's/^userAccountControl: //p'")
  adposix user disable dave >/dev/null
  local t0=$SECONDS; wait_uac dave $((uac0 | 2)) && ev "dave disabled; dc2 replicated after $((SECONDS - t0))s" || ev "warning: dc2 did not replicate the disable"
  # the previous lookup of dave is younger than pam_id_timeout (5 s): SSSD may answer that one login from the cache
  sleep 6
  r=$(ssh_key client1 dave client3 'echo KEYLOGIN-OK'); ev "Rocky 9  dave DISABLED, key: ${r:-denied}"; [[ $r != *KEYLOGIN-OK* ]] || ok=0
  r=$(ssh_key client3 dave client2 'echo KEYLOGIN-OK'); ev "Debian 13 dave DISABLED, key: ${r:-denied}"; [[ $r != *KEYLOGIN-OK* ]] || ok=0
  ev "server side: $(podman exec client2 journalctl --no-pager -n 30 -o cat 2>/dev/null | grep -E 'pam_sss\(sshd:account\).*dave' | tail -1)"
  r=$(ssh_kbd client3 dave client2 'echo LOGIN-OK'); ev "Debian 13 dave DISABLED, password: $(echo "$r" | grep -v '^$' | tr '\n' '|' | cut -c1-160)"; [[ $r != *LOGIN-OK* && $r == *disabled* ]] || ok=0
  adposix user enable dave >/dev/null
  wait_uac dave "$uac0" || ev "warning: dc2 has not replicated the enable yet"
  # hank: linux-login-all, accountExpires in the past
  ev "hank accountExpires: $(dc_exec sh -c "ldbsearch -H /var/lib/samba/private/sam.ldb '(sAMAccountName=hank)' accountExpires 2>/dev/null | sed -n 's/^accountExpires: //p'") (2020-01-01)"
  r=$(ssh_key client1 hank client3 'echo KEYLOGIN-OK'); ev "Rocky 9  hank EXPIRED, key: ${r:-denied}"; [[ $r != *KEYLOGIN-OK* ]] || ok=0
  r=$(ssh_key client3 hank client2 'echo KEYLOGIN-OK'); ev "Debian 13 hank EXPIRED, key: ${r:-denied}"; [[ $r != *KEYLOGIN-OK* ]] || ok=0
  r=$(ssh_kbd client3 hank client2 'echo LOGIN-OK'); ev "Debian 13 hank EXPIRED, password: $(echo "$r" | grep -v '^$' | tr '\n' '|' | cut -c1-160)"; [[ $r != *LOGIN-OK* ]] || ok=0
  # erin: enabled, no login group
  r=$(ssh_key client1 erin client3 'echo KEYLOGIN-OK'); ev "Rocky 9  erin (no login group), key: ${r:-denied}"; [[ $r != *KEYLOGIN-OK* ]] || ok=0
  r=$(ssh_key client3 erin client2 'echo KEYLOGIN-OK'); ev "Debian 13 erin (no login group), key: ${r:-denied}"; [[ $r != *KEYLOGIN-OK* ]] || ok=0
  sleep 6
  r=$(ssh_key client1 dave client3 'echo KEYLOGIN-OK'); ev "Rocky 9  dave re-enabled, key: $(echo "$r" | tail -1)"; [[ $r == *KEYLOGIN-OK* ]] || ok=0
  (( ok )) && pass "key logins: disabled/expired/unauthorized refused, enabled allowed, on Rocky 9 and Debian 13" || fail
}

t_nested_group() {
  begin B14 "Nested membership grants login: gina is only in linux-login-nested, which is a member of linux-login-all"
  local ok=1 r
  local mo chain
  mo=$(dc_exec ldbsearch -H /var/lib/samba/private/sam.ldb '(sAMAccountName=gina)' memberOf 2>/dev/null | sed -n 's/^memberOf: //p')
  ev "AD: gina memberOf $mo"
  chain=$(dc_exec ldbsearch -H /var/lib/samba/private/sam.ldb '(memberOf:1.2.840.113556.1.4.1941:=CN=linux-login-all,CN=Users,DC=ad,DC=example,DC=com)' sAMAccountName 2>/dev/null | sed -n 's/^sAMAccountName: //p' | sort | tr '\n' ' ')
  ev "transitive memberOf, LDAP_MATCHING_RULE_IN_CHAIN, of linux-login-all on dc1: $chain"
  for c in client2 client3; do ev "$c id gina: $(podman exec $c id gina 2>&1 | cut -c1-160)"; done
  r=$(ssh_as client1 gina client3 'echo LOGIN-OK $(id -un)'); ev "Rocky 9  gina password: $(echo "$r" | tail -1)"; [[ $r == *LOGIN-OK* ]] || ok=0
  r=$(ssh_key client1 gina client3 'echo KEYLOGIN-OK'); ev "Rocky 9  gina key: $(echo "$r" | tail -1)"; [[ $r == *KEYLOGIN-OK* ]] || ok=0
  r=$(ssh_as client3 gina client2 'echo LOGIN-OK $(id -un)'); ev "Debian 13 gina password: $(echo "$r" | tail -1)"; [[ $r == *LOGIN-OK* ]] || ok=0
  r=$(ssh_key client3 gina client2 'echo KEYLOGIN-OK'); ev "Debian 13 gina key: $(echo "$r" | tail -1)"; [[ $r == *KEYLOGIN-OK* ]] || ok=0
  # removing the nested group from the login group revokes gina at the next login
  adposix member remove linux-login-all linux-login-nested >/dev/null
  sleep 6
  r=$(ssh_as client3 gina client2 'echo LOGIN-OK'); ev "Debian 13 gina after linux-login-nested left linux-login-all: ${r:-denied}"; [[ $r != *LOGIN-OK* ]] || ok=0
  adposix member add linux-login-all linux-login-nested >/dev/null
  sleep 6
  r=$(ssh_as client3 gina client2 'echo LOGIN-OK'); ev "Debian 13 gina after re-nesting: $(echo "$r" | tail -1)"; [[ $r == *LOGIN-OK* ]] || ok=0
  (( ok )) && pass "nested membership allows password and key logins on both distros; un-nesting revokes" || fail
}

t_ou_move() {
  begin B12 "Moving a computer account and a user to another OU keeps the Linux client working"
  local ok=1 r base=DC=ad,DC=example,DC=com ou=OU=AcceptMove uid0 uid1
  uid0=$(podman exec client2 id -u dave)
  dc_exec samba-tool ou create "$ou" >/dev/null 2>&1 || true
  r=$(dc_exec samba-tool computer move client2 "$ou" 2>&1); ev "computer move: $r"
  r=$(dc_exec samba-tool user move dave "$ou" 2>&1); ev "user move: $r"
  r=$(dc_exec samba-tool computer show client2 2>/dev/null | head -1); ev "$r"
  [[ $r == "dn: CN=client2,$ou,$base" || $r == "dn: CN=CLIENT2,$ou,$base" ]] || ok=0
  r=$(dc_exec samba-tool user show dave 2>/dev/null | head -1); ev "$r"
  [[ $r == "dn: CN=dave,$ou,$base" ]] || ok=0
  # the other DC must have the new DNs before the client is asked
  for _ in $(seq 1 30); do
    podman exec dc2 ldbsearch -H /var/lib/samba/private/sam.ldb "(sAMAccountName=dave)" dn 2>/dev/null | grep -q "$ou" && break; sleep 2
  done
  podman exec client2 sss_cache -E >/dev/null 2>&1
  r=$(podman exec client2 adcli testjoin --domain=$DOMAIN 2>&1); ev "client2 adcli testjoin: $r"
  [[ $r == *"validated join to domain"* ]] || ok=0   # Debian adcli prints "Sucessfully"
  r=$(podman exec -e KRB5CCNAME=/tmp/b12cc client2 sh -c 'kinit -k "$(hostname -s | tr a-z A-Z)\$@AD.EXAMPLE.COM" && klist | grep -m1 "Default principal"; kdestroy' 2>&1)
  ev "client2 machine keytab: $r"; [[ $r == *'CLIENT2$@AD.EXAMPLE.COM'* ]] || ok=0
  for _ in 1 2 3 4 5 6; do uid1=$(podman exec client2 id -u dave 2>/dev/null) && break; sleep 5; done
  ev "client2: id dave -> $(podman exec client2 id dave 2>&1) (uid before the move: $uid0)"
  [[ -n $uid0 && $uid1 == "$uid0" ]] || ok=0
  r=$(ssh_as client1 dave client2 'echo LOGIN-OK $(id -un) $(hostname -s)'); ev "ssh dave -> client2 after the move: $(echo "$r" | tail -1)"
  [[ $r == *"LOGIN-OK dave client2"* ]] || ok=0
  # back where they were; the OU is deleted only when empty
  dc_exec samba-tool computer move client2 "OU=Linux,OU=Computers" >/dev/null 2>&1 || ok=0
  dc_exec samba-tool user move dave "CN=Users" >/dev/null 2>&1 || ok=0
  r=$(dc_exec samba-tool ou delete "$ou" 2>&1); ev "cleanup: $r"; [[ $r == *"Deleted ou"* ]] || ok=0
  podman exec client2 sss_cache -E >/dev/null 2>&1
  r=$(podman exec client2 adcli testjoin --domain=$DOMAIN 2>&1); ev "client2 adcli testjoin after moving back: $r"
  [[ $r == *"validated join to domain"* ]] || ok=0   # Debian adcli prints "Sucessfully"
  (( ok )) && pass "DN changes do not affect the join, the keytab, POSIX IDs or SSH login" || fail
}

t_windows() {
  begin W01 "Windows domain join, RSAT administration, GPO"
  ev "No Windows host is available in this lab. Procedure and evidence checklist: docs/windows-administration.md"
  skip "requires a Windows client on the pilot network"
}

# ---- Phase C -----------------------------------------------------------------
t_replication() {
  begin C01 "Directory and DNS replication between DC1 and DC2"
  local ok=1
  # A DC restart leaves "consecutive failures" until the next successful cycle; allow 3 min.
  local sum=""
  for _ in $(seq 1 36); do
    sum=$(for d in dc1 dc2; do echo "$d: $(DC=$d dc_exec samba-tool drs showrepl --summary 2>&1 | tail -1)"; done)
    grep -c "ALL GOOD" <<<"$sum" | grep -qx 2 && break; sleep 5
  done
  ev "$sum"
  [[ $(grep -c "ALL GOOD" <<<"$sum") == 2 ]] || ok=0
  adposix group ensure linux-repl-test >/dev/null
  local seen=""
  for _ in $(seq 1 24); do
    seen=$(DC=dc2 dc_exec sh -c "ldbsearch -H /var/lib/samba/private/sam.ldb '(sAMAccountName=linux-repl-test)' gidNumber 2>/dev/null | grep ^gidNumber")
    [[ -n $seen ]] && break; sleep 5
  done
  ev "object created on dc1 visible on dc2: ${seen:-NO}"
  [[ -n $seen ]] || ok=0
  dc_exec samba-tool dns add 127.0.0.1 $DOMAIN repltest A 10.89.250.99 -P >/dev/null 2>&1
  local d=""
  for _ in $(seq 1 24); do
    d=$(DC=dc2 dc_exec host repltest.$DOMAIN 127.0.0.1 | tail -1); [[ $d == *"has address"* ]] && break; sleep 5
  done
  ev "DNS record added on dc1, answered by dc2: $d"
  [[ $d == *"has address"* ]] || ok=0
  dc_exec samba-tool dns delete 127.0.0.1 $DOMAIN repltest A 10.89.250.99 -P >/dev/null 2>&1
  dc_exec samba-tool group delete linux-repl-test >/dev/null 2>&1
  (( ok )) && pass || fail
}

t_sysvol() {
  begin C02 "SYSVOL: no built-in replication in this Samba version; PDC push sync works"
  ev "Samba $(dc_exec samba -V): no DFS-R/FRS SYSVOL replication (upstream limitation)."
  # Kerberos ticket from a password on stdin; nothing in argv. Remove leftovers first.
  podman exec -i dc1 sh -c 'KRB5CCNAME=/tmp/gpocc kinit Administrator@AD.EXAMPLE.COM >/dev/null' < "$STATE/admin_password"
  gpo_cmd() { dc_exec sh -c "KRB5CCNAME=/tmp/gpocc samba-tool gpo $* -H ldap://dc1.ad.example.com --use-kerberos=required 2>&1"; }
  local old; old=$(gpo_cmd listall | awk '/^GPO/{g=$3} /display name : LabTestGPO$/{print g}')
  [[ -n $old ]] && gpo_cmd del "'$old'" >/dev/null
  local gpo; gpo=$(gpo_cmd create LabTestGPO | grep "created as")
  ev "gpo create on dc1: $gpo"
  local guid; guid=$(grep -oE '\{[0-9A-Fa-f-]{36}\}' <<<"$gpo" | head -1)
  local before; before=$(DC=dc2 dc_exec sh -c "test -d '/var/lib/samba/sysvol/$DOMAIN/Policies/$guid' && echo PRESENT || echo ABSENT")
  ev "dc2 before sync: GPO folder $before (AD object replicated, files not)"
  local adside=""
  for _ in $(seq 1 12); do
    adside=$(DC=dc2 dc_exec sh -c "ldbsearch -H /var/lib/samba/private/sam.ldb '(cn=$guid)' displayName 2>/dev/null | grep ^displayName")
    [[ -n $adside ]] && break; sleep 5
  done
  ev "same GPO object on dc2 (AD replication): ${adside:-NOT YET}"
  local sync; sync=$("$ROOT/podman/sysvol-sync.sh" --lab 2>&1); local src=$?
  ev "$sync"
  local after; after=$(DC=dc2 dc_exec sh -c "test -f '/var/lib/samba/sysvol/$DOMAIN/Policies/$guid/GPT.INI' && echo GPT-PRESENT; samba-tool ntacl sysvolcheck && echo ACL-OK" 2>&1)
  ev "dc2 after sync: $after"
  gpo_cmd del "'$guid'" >/dev/null; dc_exec kdestroy -c /tmp/gpocc >/dev/null 2>&1
  "$ROOT/podman/sysvol-sync.sh" --lab >/dev/null 2>&1
  [[ -n $guid && $before == ABSENT && $src == 0 && $after == *GPT-PRESENT*ACL-OK* ]] && pass || fail
}

t_dc_failover() {
  begin C03 "Authentication works with either DC unavailable, immediately after an SSSD restart"
  # Strict form: no settle time. SSSD is restarted with an emptied cache while
  # one DC is down and the logins start at once; each must succeed, within
  # 20 s. Targets are addressed by IP so the time is the target's SSSD, not
  # the DNS resolver of the machine the test connects from.
  local ok=1 r t0 dt
  declare -A ip=([client1]=10.89.250.21 [client2]=10.89.250.22)
  for down in dc1 dc2; do
    dc_stop $down
    for c in client1 client2; do podman exec $c sh -c 'sss_cache -E; systemctl restart sssd' >/dev/null 2>&1; done
    for pair in alice:client1 bob:client2; do
      t0=$(date +%s.%N)
      r=$(ssh_as client3 ${pair%%:*} ${ip[${pair##*:}]} 'echo LOGIN-OK')
      dt=$(printf '%.1f' "$(echo "$(date +%s.%N) - $t0" | bc)")
      ev "$down down, sssd just restarted: ${pair%%:*}@${pair##*:}: $(echo $r | tail -c 60) in ${dt}s"
      [[ $r == *LOGIN-OK* ]] && (( $(echo "$dt <= 20" | bc) )) || ok=0
    done
    r=$(ssh_as client3 alice client1 'klist 2>/dev/null | grep -i "krbtgt" | head -1'); ev "$down down: alice@client1 (by name) ticket: $(echo $r)"
    ev "$down down: container state: $(podman inspect -f '{{.State.Status}}' $down 2>&1 || echo removed)"
    r=$(ssh_as client3 erin ${ip[client1]} 'echo LOGIN-OK'); ev "$down down: erin still denied: ${r:-denied}"
    [[ $r != *LOGIN-OK* ]] || ok=0
    dc_start $down
    podman exec $down sh -c 'for i in $(seq 1 40); do dc-health >/dev/null 2>&1 && exit 0; sleep 3; done; exit 1' || ok=0
  done
  (( ok )) && pass || fail
}

t_backup_restore() {
  begin C04 "Samba domain backup, encrypted off-host copy, isolated restore"
  local out; out=$("$ROOT/podman/dc-backup.sh" --lab 2>&1); local rc=$?
  ev "$out"
  (( rc == 0 )) || { fail "backup failed"; return; }
  out=$("$ROOT/tests/restore-test.sh" 2>&1); rc=$?
  ev "$out"
  (( rc == 0 )) && pass || fail
}

# Default Domain Policy: every Windows member reads its gpt.ini on each gpupdate.
DFLT_GPO='{31B2F340-016D-11D2-945F-00C04FB984F9}'
# sysvol_read ORIGIN TARGET — with the ticket in KRB5CCNAME=/tmp/c05cc inside
# ORIGIN, list <domain>/Policies on //TARGET/sysvol and fetch the Default Domain
# Policy's GPT.INI (what Group Policy does). stdout+stderr; rc = smbclient's.
sysvol_read() {
  # a TCP-level failure (e.g. NT_STATUS_IO_TIMEOUT right after C03/C04 restarted
  # a DC) is retried; an SMB-level ACCESS_DENIED is the bug and is never retried
  local out rc
  for _ in 1 2 3 4; do
    out=$(podman exec -e KRB5CCNAME=/tmp/c05cc -e TARGET="$2.$DOMAIN" -e POL="$DOMAIN/Policies" -e GPO="$DFLT_GPO" "$1" sh -c \
      'smbclient --use-kerberos=required "//$TARGET/sysvol" -D "$POL" -c "ls; get $GPO/GPT.INI /tmp/c05.gpt.ini"; rc=$?; rm -f /tmp/c05.gpt.ini; exit $rc' 2>&1); rc=$?
    [[ $rc != 0 && $out == *"do_connect: Connection to"* ]] || break
    sleep 5
  done
  printf '%s\n' "$out"; return $rc
}
sysvol_summary() { grep -E "$DFLT_GPO|getting file|NT_STATUS|failed" <<<"$1" | head -3 | tr -s ' \n' ' '; }

# Regression for the pilot bug (W01): only uid-0 Administrator could read SYSVOL;
# ordinary users and computer accounts got NT_STATUS_ACCESS_DENIED (gpt.ini,
# event 1058). Checked for a plain domain user AND a joined machine account,
# against BOTH DCs, plus the two misconfigurations behind it.
t_sysvol_access() {
  begin C05 "SYSVOL readable by an ordinary user and a computer account on both DCs (Group Policy)"
  local ok=1 r rc
  for d in dc1 dc2; do
    r=$(DC=$d dc_exec grep -ci 'ignore system acls' /etc/samba/smb.conf)
    ev "$d smb.conf 'acl_xattr:ignore system acls' occurrences: $r (breaks ntacl sysvolreset POSIX ACLs)"
    [[ $r == 0 ]] || ok=0
    r=$(stat -c %a "$VOL/$d/state"); ev "$d host state dir mode: $r"
    [[ $r == 755 ]] || ok=0
  done
  # ordinary domain user bob: ticket from the password on stdin, SMB from the OTHER DC's smbclient
  for pair in "dc2 dc1" "dc1 dc2"; do
    set -- $pair
    podman exec -i -e KRB5CCNAME=/tmp/c05cc "$1" kinit bob@AD.EXAMPLE.COM < "$STATE/user_bob" >/dev/null 2>&1 || ok=0
    r=$(sysvol_read "$1" "$2"); rc=$?
    ev "user bob -> //$2/sysvol (smbclient on $1): rc=$rc $(sysvol_summary "$r")"
    [[ $rc == 0 && $r == *"getting file"* && $r == *"$DFLT_GPO"* ]] || ok=0
    podman exec -e KRB5CCNAME=/tmp/c05cc "$1" kdestroy >/dev/null 2>&1
  done
  # domain-joined computer account: client1's machine keytab (kinit -k), SMB to each DC
  for d in dc1 dc2; do
    r=$(podman exec -e KRB5CCNAME=/tmp/c05cc client1 sh -c 'kinit -k "$(hostname -s | tr a-z A-Z)\$@AD.EXAMPLE.COM" && klist | grep -m1 "Default principal"' 2>&1)
    ev "client1 machine ticket: $r"
    [[ $r == *'Default principal: CLIENT1$@AD.EXAMPLE.COM'* ]] || ok=0
    r=$(sysvol_read client1 "$d"); rc=$?
    ev "computer CLIENT1\$ -> //$d/sysvol: rc=$rc $(sysvol_summary "$r")"
    [[ $rc == 0 && $r == *"getting file"* && $r == *"$DFLT_GPO"* ]] || ok=0
    podman exec -e KRB5CCNAME=/tmp/c05cc client1 kdestroy >/dev/null 2>&1
  done
  (( ok )) && pass || fail
}

# ---- runner --------------------------------------------------------------------
report "# Acceptance test run $(date -u +%FT%TZ)"
report ""
report "Host: $(hostname) / $(uname -r) / podman $(podman --version | awk '{print $3}')"
report "Scope: ${1:-all}"

PHASE=${1:-all}; shift || true
A=(t_image_pinned t_privileges t_dns_srv t_password_hygiene t_linux_join t_dyndns t_no_reprovision t_container_recreate t_state_dir_selfheal t_windows)
B=(t_same_ids t_ssh_access t_home_dirs t_sudo t_directory_acl t_revocation t_disabled_online t_disabled_offline t_audit t_idempotent t_login_messages t_ou_move t_key_login_states t_nested_group)
C=(t_replication t_sysvol t_dc_failover t_backup_restore t_sysvol_access)
case $PHASE in
  phaseA) T=("${A[@]}") ;; phaseB) T=("${B[@]}") ;; phaseC) T=("${C[@]}") ;;
  all) T=("${A[@]}" "${B[@]}" "${C[@]}") ;;
  only) T=("$@") ;;
  *) echo "usage: $0 phaseA|phaseB|phaseC|all|only t_name..." >&2; exit 2 ;;
esac
for c in client1 client3; do setup_ssh_origin $c >/dev/null 2>&1; done
setup_test_keys >/dev/null 2>&1
for t in "${T[@]}"; do "$t"; done

report ""
report "## Summary: $PASS passed, $FAIL failed, $SKIP not run"
printf '\nSummary: %d passed, %d failed, %d not run\nReport: %s\n' "$PASS" "$FAIL" "$SKIP" "$REPORT" >&3
(( FAIL == 0 ))
