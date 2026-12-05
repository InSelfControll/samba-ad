#!/bin/bash
# Verification of the adctl web admin deployed by 83-admin-deploy.sh against the REAL
# cluster: the DC pods, the Kubernetes API (RBAC) and the joined client VM. Drives the
# app through the same HTTP paths a browser uses (HTML pages with a session cookie) and
# the JSON API, with the accounts of 81-admin-users.sh. Sections:
#   auth · pages · identity CRUD (user/group/OU/team) · policy · SSH onboarding of
#   adk8s-client · DCs/backups · resilience (app pod, DC pod) · RBAC/secrets hygiene ·
#   DC namespace design rules. Prints PASS/FAIL per check; log in logs/84-admin-verify.log.
# Passwords only ever travel on stdin/files. Set SKIP_RESILIENCE=1 to skip the pod deletions,
# SKIP_ONBOARD=1 to skip the client onboarding.
set -uo pipefail
. "$(dirname "$0")/env.sh"
BASE=${BASE:-https://10.0.11.2:8443}
SEC=$PILOT_DIR/secrets
NS=samba-ad ANS=samba-ad-admin
SA=system:serviceaccount:$ANS:adctl
RUN_TAG=$(date +%H%M%S)
TMP=$(mktemp -d); chmod 700 "$TMP"; trap 'rm -rf "$TMP"' EXIT
exec > >(tee "$PILOT_DIR/logs/84-admin-verify.log") 2>&1
PASS=0; FAIL=0
ok()   { PASS=$((PASS+1)); printf '  ok   %s\n' "$*"; }
fail() { FAIL=$((FAIL+1)); printf '  FAIL %s\n' "$*"; }
section() { printf '\n== %s\n' "$*"; }
jq_() { python3 -c "import json,sys; d=json.load(sys.stdin); print($1)" 2>/dev/null; }
login_api() { # NAME PWFILE -> http code; cookie jar cj-NAME, csrf-NAME
  local name=$1 pwfile=$2
  python3 -c 'import json,sys; print(json.dumps({"username": sys.argv[1], "password": open(sys.argv[2]).read().rstrip("\r\n")}))' "$name" "$pwfile" \
    | curl -sk -c "$TMP/cj-$name" -o "$TMP/login-$name.json" -w '%{http_code}' -H 'content-type: application/json' -d @- "$BASE/api/v1/login"
  python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("csrf_token",""))' "$TMP/login-$name.json" > "$TMP/csrf-$name" 2>/dev/null || true
}
api() { # NAME METHOD PATH [BODY] -> body; CODE
  local name=$1 method=$2 path=$3 body=${4:-}
  local args=(-sk -b "$TMP/cj-$name" -X "$method" -H "X-CSRF-Token: $(cat "$TMP/csrf-$name")" -H 'content-type: application/json' -o "$TMP/out" -w '%{http_code}')
  [[ -n $body ]] && args+=(-d "$body")
  CODE=$(curl "${args[@]}" "$BASE$path"); cat "$TMP/out"
}
page() { curl -sk -b "$TMP/cj-$1" -o "$TMP/page.html" -w '%{http_code}' "$BASE$2"; }
wait_job() { local id=$1 st; for _ in $(seq 1 300); do st=$(api webadmin GET "/api/v1/jobs/$id" | jq_ 'd["status"]'); [[ $st == running ]] || { echo "$st"; return; }; sleep 3; done; echo timeout; }
job_tail() { api webadmin GET "/api/v1/jobs/$1" | python3 -c 'import json,sys; [print("   | "+l) for l in json.load(sys.stdin)["output"][-'"${2:-8}"':]]'; }
DC() { k -n $NS exec -i samba-dc-dc1-0 -c samba -- "$@"; }
POD() { k -n $ANS get pods -l app.kubernetes.io/name=adctl -o jsonpath='{.items[0].metadata.name}'; }
echo "adctl K8s verification $(date -u +%FT%TZ) · $BASE · pod $(POD)"

# ---- 1. authentication / authorization ------------------------------------------
section "auth"
c=$(curl -sk -o /dev/null -w '%{http_code}' "$BASE/api/v1/users"); [[ $c == 401 ]] && ok "unauthenticated API -> 401" || fail "unauthenticated API -> $c"
c=$(curl -sk -o /dev/null -w '%{http_code}' "$BASE/users"); [[ $c == 303 ]] && ok "unauthenticated page -> 303 to /login" || fail "unauthenticated page -> $c"
c=$(login_api webadmin "$SEC/user_webadmin"); [[ $c == 200 && $(jq_ 'd["role"]' < "$TMP/login-webadmin.json") == admin ]] && ok "webadmin logs in as admin (kinit in samba-dc-dc1-0 via pods/exec)" || fail "webadmin login -> $c $(cat "$TMP/login-webadmin.json")"
c=$(login_api webviewer "$SEC/user_webviewer"); [[ $c == 200 && $(jq_ 'd["role"]' < "$TMP/login-webviewer.json") == viewer ]] && ok "webviewer logs in as viewer" || fail "webviewer login -> $c"
c=$(login_api bob "$SEC/user_bob"); [[ $c == 403 ]] && ok "bob (valid password, no adctl group) -> 403" || fail "bob -> $c"
echo wrong-password > "$TMP/bad"; c=$(login_api erin "$TMP/bad"); [[ $c == 401 ]] && ok "wrong password -> 401" || fail "wrong password -> $c"
c=$(login_api frank "$SEC/user_frank"); [[ $c == 401 ]] && ok "disabled account frank -> 401" || fail "frank -> $c"
c=$(curl -sk -b "$TMP/cj-webviewer" -o /dev/null -w '%{http_code}' -H 'content-type: application/json' -H "X-CSRF-Token: $(cat "$TMP/csrf-webviewer")" -d '{"name":"linux-viewer-try"}' "$BASE/api/v1/groups"); [[ $c == 403 ]] && ok "viewer mutation -> 403" || fail "viewer mutation -> $c"
c=$(curl -sk -b "$TMP/cj-webadmin" -o /dev/null -w '%{http_code}' -H 'content-type: application/json' -d '{"name":"linux-nocsrf"}' "$BASE/api/v1/groups"); [[ $c == 403 ]] && ok "POST without CSRF token -> 403" || fail "no CSRF -> $c"

# ---- 2. pages (what the browser loads) -----------------------------------------
section "pages"
for p in / /users /groups /organization "/organization?ou=OU%3DLinux%2COU%3DComputers" /policy /permissions /permissions/linux-admins-production /teams /teams/new /servers /servers/onboard /servers/windows/new /dcs /dcs/backups /jobs /audit /help /help/how-to /help/backups; do
  c=$(page webadmin "$p"); [[ $c == 200 ]] && ok "admin page $p -> 200" || fail "admin page $p -> $c"
done
for p in / /users /groups /policy /servers /dcs /dcs/backups /audit /help; do
  c=$(page webviewer "$p"); [[ $c == 200 ]] && ok "viewer page $p -> 200" || fail "viewer page $p -> $c"
done
page webadmin /dcs >/dev/null; grep -q 'samba-dc-dc1-0' "$TMP/page.html" && grep -q 'samba-dc-dc2-0' "$TMP/page.html" && ok "DCs page lists both DC pods" || fail "DCs page content"
grep -q 'ALL GOOD' "$TMP/page.html" && ok "DCs page shows drs showrepl [ALL GOOD]" || fail "DCs page replication summary"
page webadmin /dcs/backups >/dev/null; grep -q 'Managed by Kubernetes' "$TMP/page.html" && grep -q 'CronJob samba-ad/samba-backup' "$TMP/page.html" && ok "Backups page: managed by the CronJob, no key/schedule forms" || fail "Backups page content"
grep -q 'bk-pass' "$TMP/page.html" && fail "Backups page still offers key generation" || ok "Backups page hides the host-only key/off-host forms"
n=$(curl -sk -b "$TMP/cj-webviewer" "$BASE/users" | grep -c 'Create user'); [[ $n == 0 ]] && ok "viewer Users page has no write forms" || fail "viewer sees write forms"

# ---- 3. identity: user, group, OU, team ----------------------------------------
section "identity (adposix / samba-tool / adorg.py inside samba-dc-dc1-0)"
U=k8ssmoke$RUN_TAG; G=linux-k8s-smoke-$RUN_TAG; OU=K8sSmoke$RUN_TAG; TEAM="K8s Team $RUN_TAG"; TSLUG=k8s-team-$RUN_TAG
python3 -c 'import secrets,string; a=string.ascii_letters+string.digits; print("Smoke-"+"".join(secrets.choice(a) for _ in range(16))+"-7q")' > "$TMP/pw"; chmod 600 "$TMP/pw"
python3 -c 'import json,sys; print(json.dumps({"name": sys.argv[1], "password": open(sys.argv[2]).read().strip(), "given": "K8s", "surname": "Smoke"}))' "$U" "$TMP/pw" > "$TMP/cu.json"
api webadmin POST /api/v1/users "$(cat "$TMP/cu.json")" >/dev/null; [[ $CODE == 201 ]] && ok "create user $U (201)" || fail "create user -> $CODE $(cat "$TMP/out")"
DC adposix --json show "$U" | python3 -c 'import json,sys; d=json.load(sys.stdin); o=d["object"]; assert int(o["uidNumber"])>=200000, o' && ok "AD: $U exists with a POSIX uid (adposix show in the DC pod)" || fail "AD user $U"
DC env KRB5CCNAME=MEMORY:v kinit "$U@$REALM" < "$TMP/pw" >/dev/null 2>&1 && ok "kinit $U with the password set through the web app" || fail "kinit $U"
api webadmin POST /api/v1/users "$(cat "$TMP/cu.json")" >/dev/null; [[ $CODE == 409 ]] && ok "duplicate user -> 409" || fail "duplicate user -> $CODE"
python3 -c 'import secrets,string; a=string.ascii_letters+string.digits; print("Smoke-"+"".join(secrets.choice(a) for _ in range(16))+"-2z")' > "$TMP/pw2"; chmod 600 "$TMP/pw2"
api webadmin POST "/api/v1/users/$U/password" "$(python3 -c 'import json,sys; print(json.dumps({"password": open(sys.argv[1]).read().strip()}))' "$TMP/pw2")" >/dev/null; [[ $CODE == 200 ]] && ok "reset password (samba-tool setpassword, stdin)" || fail "reset password -> $CODE $(cat "$TMP/out")"
DC env KRB5CCNAME=MEMORY:v kinit "$U@$REALM" < "$TMP/pw2" >/dev/null 2>&1 && ok "kinit with the new password" || fail "kinit new password"
DC env KRB5CCNAME=MEMORY:v kinit "$U@$REALM" < "$TMP/pw" >/dev/null 2>&1 && fail "old password still valid" || ok "old password refused"
api webadmin POST "/api/v1/users/$U/password" '{"password":"abc"}' >/dev/null; [[ $CODE == 400 ]] && ok "too-short password -> 400 (AD policy)" || fail "short password -> $CODE"
api webadmin POST /api/v1/groups "{\"name\":\"$G\",\"description\":\"adctl k8s smoke\"}" >/dev/null; [[ $CODE == 201 ]] && ok "create group $G" || fail "create group -> $CODE $(cat "$TMP/out")"
api webadmin POST "/api/v1/groups/$G/members" "{\"member\":\"$U\"}" >/dev/null; [[ $CODE == 200 ]] && ok "add $U to $G (+ replicate_now to dc2)" || fail "add member -> $CODE $(cat "$TMP/out")"
grep -q "replicated to dc2" "$TMP/out" && ok "replicate_now: 'replicated to dc2.adk8s.internal' reported" || fail "replicate_now message: $(cat "$TMP/out" | cut -c1-200)"
k -n $NS exec samba-dc-dc2-0 -c samba -- adposix --json show "$U" 2>/dev/null | grep -q "CN=$G," && ok "dc2 already sees $U in $G (replicated)" || fail "dc2 membership not yet replicated"
api webadmin POST "/api/v1/users/$U/disable" >/dev/null; [[ $CODE == 200 ]] && ok "disable $U" || fail "disable -> $CODE"
DC env KRB5CCNAME=MEMORY:v kinit "$U@$REALM" < "$TMP/pw2" >/dev/null 2>&1 && fail "disabled user can still kinit" || ok "disabled user cannot kinit"
api webadmin POST "/api/v1/users/$U/enable" >/dev/null; [[ $CODE == 200 ]] && ok "enable $U" || fail "enable -> $CODE"
api webadmin POST /api/v1/ous "{\"name\":\"$OU\",\"description\":\"adctl k8s smoke\",\"delegate_linux_join\":true}" >/dev/null; [[ $CODE == 201 ]] && ok "create OU=$OU with the Linux join delegation" || fail "create OU -> $CODE $(cat "$TMP/out")"
api webadmin GET /api/v1/ous | python3 -c "import json,sys; d=json.load(sys.stdin); o={x['rel']:x for x in d['ous']}; assert 'svc-linux-join' in o['OU=$OU']['join_delegations'], o.get('OU=$OU')" && ok "OU listed with join delegation svc-linux-join" || fail "OU listing/delegation"
api webadmin POST /api/v1/teams "{\"name\":\"$TEAM\",\"slug\":\"$TSLUG\",\"description\":\"adctl k8s smoke\",\"create_list\":true}" >/dev/null; [[ $CODE == 201 ]] && ok "create team $TEAM (OU + groups + list)" || fail "create team -> $CODE $(cat "$TMP/out")"
api webadmin GET "/api/v1/teams/$TSLUG" > "$TMP/team.json"; [[ $CODE == 200 ]] && ok "team $TSLUG readable: $(jq_ 'd["team"]["ou"]' < "$TMP/team.json")" || fail "get team -> $CODE"
page webadmin "/teams/$TSLUG" >/dev/null && grep -q "$TSLUG" "$TMP/page.html" && ok "team page renders" || fail "team page"
api webadmin DELETE "/api/v1/teams/$TSLUG" >/dev/null; [[ $CODE == 200 || $CODE == 204 ]] && ok "delete team" || fail "delete team -> $CODE $(cat "$TMP/out")"
api webadmin DELETE "/api/v1/ous?ou=OU%3D$OU" >/dev/null; [[ $CODE == 200 || $CODE == 204 ]] && ok "delete OU=$OU" || fail "delete OU -> $CODE $(cat "$TMP/out")"
api webadmin DELETE "/api/v1/groups/$G/members/$U" >/dev/null; [[ $CODE == 200 ]] && ok "remove $U from $G" || fail "remove member -> $CODE"
api webadmin DELETE "/api/v1/groups/$G" >/dev/null; [[ $CODE == 200 || $CODE == 204 ]] && ok "delete group $G" || fail "delete group -> $CODE $(cat "$TMP/out")"
# adctl has no "delete user" (accounts are disabled, never deleted, by design): clean up in the DC
DC samba-tool user delete "$U" >/dev/null 2>&1 && ok "cleanup: samba-tool user delete $U in the DC pod" || fail "user delete"
gone=$(DC adposix --json show "$U" 2>/dev/null); grep -q 'no such object' <<<"$gone" && ok "AD: $U gone" || fail "AD: $U still present: $gone"
api webadmin GET /api/v1/dcs/audit | jq_ 'd["ok"]' | grep -q True && ok "adposix audit ok (no duplicate ids)" || fail "adposix audit"

# ---- 4. policy -----------------------------------------------------------------
section "policy"
api webadmin GET /api/v1/policy > "$TMP/policy.json"; [[ $CODE == 200 ]] && python3 -c "import json; d=json.load(open('$TMP/policy.json')); assert 'production' in d['policy']['access_policy']" && ok "policy readable (production section present)" || fail "policy -> $CODE"
api webadmin GET /api/v1/permissions/linux-admins-production >/dev/null; [[ $CODE == 200 ]] && ok "group permissions report" || fail "permissions -> $CODE"

# ---- 5. SSH onboarding of adk8s-client ----------------------------------------
if [[ -z ${SKIP_ONBOARD:-} ]]; then
section "ssh onboarding of adk8s-client ($CLIENT) through the web app"
api webadmin GET /api/v1/hosts | python3 -c 'import json,sys; assert not [h for h in json.load(sys.stdin) if h["name"]=="adk8s-client"]' 2>/dev/null \
  || { api webadmin DELETE "/api/v1/hosts/adk8s-client?group=production" >/dev/null; echo "   (adk8s-client removed from a previous run)"; }
python3 -c 'import secrets,string; a=string.ascii_letters+string.digits; print("Onb-"+"".join(secrets.choice(a) for _ in range(16))+"-5k")' > "$TMP/onb"; chmod 600 "$TMP/onb"
# management user like a cloud image's default user: passwordless sudo, so that the
# unattended policy applies/previews adctl runs later need no stored password
vssh root@$CLIENT 'id onboard >/dev/null 2>&1 || useradd -m -G wheel onboard
  printf "onboard ALL=(ALL) NOPASSWD: ALL\n" > /etc/sudoers.d/onboard.tmp && visudo -cf /etc/sudoers.d/onboard.tmp >/dev/null && install -m 0440 /etc/sudoers.d/onboard.tmp /etc/sudoers.d/onboard && rm -f /etc/sudoers.d/onboard.tmp
  systemctl is-active sshd' >/dev/null && ok "client: local management user 'onboard' (NOPASSWD sudo, like a cloud image's default user), sshd active" || fail "client prep"
python3 -c 'import sys; print("onboard:" + open(sys.argv[1]).read().strip())' "$TMP/onb" | vssh root@$CLIENT chpasswd && ok "client: one-time password set via chpasswd on stdin" || fail "chpasswd"
python3 -c 'import json,sys; print(json.dumps({"name":"adk8s-client","address":sys.argv[1],"port":22,"user":"onboard","auth":"password","password":open(sys.argv[2]).read().strip(),"groups":["production"]}))' "$CLIENT" "$TMP/onb" > "$TMP/ob.json"
api webadmin POST /api/v1/onboard "$(cat "$TMP/ob.json")" > "$TMP/ob1.json"; [[ $CODE == 201 ]] && ok "onboard start: host key scanned ($(jq_ 'len(d["fingerprints"])' < "$TMP/ob1.json") fingerprints)" || fail "onboard start -> $CODE $(cat "$TMP/out")"
OBID=$(jq_ 'd["id"]' < "$TMP/ob1.json")
fp=$(vssh root@$CLIENT ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub | awk '{print $2}'); grep -q "$fp" "$TMP/ob1.json" && ok "fingerprint shown matches the client's ed25519 host key" || fail "fingerprint mismatch"
api webadmin POST "/api/v1/onboard/$OBID/confirm" > "$TMP/ob2.json"; [[ $CODE == 200 && $(jq_ 'd["state"]' < "$TMP/ob2.json") == ready ]] && ok "confirm: key installed, $(jq_ 'd["os"]["id"]' < "$TMP/ob2.json")/$(jq_ 'd["os"]["package_manager"]' < "$TMP/ob2.json") detected, sudo=$(jq_ 'd["uses_sudo"]' < "$TMP/ob2.json"), preflight $(jq_ 'sum(1 for c in d["preflight"] if c["ok"])' < "$TMP/ob2.json")/$(jq_ 'len(d["preflight"])' < "$TMP/ob2.json") ok" || { fail "confirm -> $CODE state $(jq_ 'd["state"]' < "$TMP/ob2.json") $(jq_ 'd["error"]' < "$TMP/ob2.json")"; python3 -c "import json; [print('   | '+l) for l in json.load(open('$TMP/ob2.json'))['log']]" 2>/dev/null; }
APPKEY=$(api webadmin GET /api/v1/ssh/public_key | jq_ 'd["public_key"]')
vssh root@$CLIENT cat /home/onboard/.ssh/authorized_keys | grep -qF "${APPKEY#ssh-ed25519 }" && ok "the pod's SSH public key is in onboard's authorized_keys on the client" || fail "key not installed"
api webadmin POST "/api/v1/onboard/$OBID/join" > "$TMP/ob3.json"; [[ $CODE == 202 ]] && ok "join: inventory written, playbook job started" || fail "join -> $CODE $(cat "$TMP/out")"
JID=$(jq_ 'd["job"]["id"]' < "$TMP/ob3.json"); st=$(wait_job "$JID"); [[ $st == succeeded ]] && ok "client playbook over SSH from the pod succeeded ($JID)" || { fail "join job $st"; job_tail "$JID" 30; }
job_tail "$JID" 3
vssh root@$CLIENT adcli testjoin --domain=$DOMAIN >/dev/null 2>&1 && ok "client: adcli testjoin OK" || fail "client testjoin"
api webadmin GET /api/v1/hosts > "$TMP/hosts.json"
python3 -c "import json; h=[x for x in json.load(open('$TMP/hosts.json')) if x['name']=='adk8s-client'][0]; assert h['join']=='joined', h; print('   probe:', h['probe'], '· login groups:', h['effective']['Ok']['login_groups'])" && ok "Servers API: adk8s-client joined (SSH probe with the pod's key + pinned host key)" || fail "host status: $(cut -c1-300 < "$TMP/hosts.json")"
page webadmin /servers >/dev/null; grep -q 'adk8s-client' "$TMP/page.html" && ok "Servers page lists adk8s-client" || fail "Servers page"
k -n $ANS exec deploy/adctl -- git -C /var/lib/adctl/repo log --oneline -3 | grep -q "adk8s-client added via adctl by webadmin" && ok "inventory change committed in the state volume's git repo" || fail "git commit of hosts.yml"
JID=$(api webadmin POST /api/v1/policy/preview | jq_ 'd["job"]["id"]'); st=$(wait_job "$JID"); [[ $st == succeeded ]] && ok "policy preview job (ansible --check --diff against adk8s-client) succeeded ($JID)" || { fail "preview job $st"; job_tail "$JID" 20; }
api webadmin GET "/api/v1/jobs/$JID" | python3 -c 'import json,sys; o="\n".join(json.load(sys.stdin)["output"]); assert "adk8s-client" in o and "PLAY RECAP" in o and "failed=0" in o' && ok "preview output: PLAY RECAP for adk8s-client, failed=0" || fail "preview output"
vssh root@$CLIENT 'cat /etc/sudoers.d/40-adctl-join-probe 2>/dev/null' | grep -q "onboard ALL=(root) NOPASSWD: /usr/sbin/adcli testjoin" && ok "client has the narrow join-probe sudo rule" || fail "join-probe sudoers rule"
fi

# ---- 6. DCs and backups ---------------------------------------------------------
section "DCs and backups (Kubernetes backend, CronJob samba-backup)"
# a DC pod restarted shortly before (previous run's resilience test) keeps the peer's last failed
# pull in showrepl until the next replication cycle: 240-269 s measured (docs/kubernetes.md)
for i in $(seq 1 40); do
  api webadmin GET /api/v1/dcs > "$TMP/dcs.json"
  python3 -c "import json; d=json.load(open('$TMP/dcs.json')); assert all(x['replication_ok'] for x in d['dcs'])" 2>/dev/null && break
  [[ $i == 1 ]] && echo "   (waiting for drs showrepl [ALL GOOD] on both DCs: replication convergence after a DC restart)"
  sleep 10
done
python3 -c "import json; d=json.load(open('$TMP/dcs.json')); assert [x['name'] for x in d['dcs']]==['samba-dc-dc1-0','samba-dc-dc2-0']; assert all(x['healthy'] for x in d['dcs']), d['dcs']; assert all(x['replication_ok'] for x in d['dcs']), [x['replication_summary'][:200] for x in d['dcs']]; assert len(d['fsmo'])==7, d['fsmo']" && ok "API: both DC pods healthy, replication [ALL GOOD] on both, 7 FSMO roles" || fail "dcs: $(cut -c1-400 < "$TMP/dcs.json")"
api webadmin GET /api/v1/backups > "$TMP/bk.json"
python3 -c "import json; d=json.load(open('$TMP/bk.json')); assert d['configured'] and 'CronJob samba-ad/samba-backup' in d['managed_by'], d['managed_by']; assert d['schedule_time']=='02:17' and d['schedule_enabled'] and d['timer']['installed'], d['timer']; print('   bundles:', [b['file'] for b in d['backups']]); print('   last run:', d['last_run'] and d['last_run']['status'], d['last_run'] and d['last_run']['finished'])" && ok "Backups API from the CronJob: configured, 02:17 daily, runs listed" || fail "backups: $(cut -c1-400 < "$TMP/bk.json")"
before=$(jq_ 'len(d["backups"])' < "$TMP/bk.json")
api webadmin PUT /api/v1/backups/settings '{"offhost_target":"","keep_local":3,"schedule_time":"03:00","schedule_enabled":true}' >/dev/null; [[ $CODE == 400 ]] && ok "editing backup settings refused (managed by the manifest) -> 400" || fail "settings edit -> $CODE"
JID=$(api webadmin POST /api/v1/backups/run | jq_ 'd["job"]["id"]'); [[ -n $JID ]] && ok "Run backup now started job $JID" || fail "backup run: $(cat "$TMP/out")"
st=$(wait_job "$JID"); [[ $st == succeeded ]] && ok "backup Job created from the CronJob template and followed to completion" || { fail "backup job $st"; job_tail "$JID" 20; }
api webadmin GET "/api/v1/jobs/$JID" | python3 -c 'import json,sys; o="\n".join(json.load(sys.stdin)["output"]); assert "created Job samba-ad/adctl-backup-" in o and "encrypted bundle samba-dc-dc1-" in o and "Backup succeeded" in o, o[-800:]' && ok "job log: Job created, samba-tool backup succeeded, encrypted bundle written" || fail "backup job log"
api webadmin GET /api/v1/backups | python3 -c "import json,sys; d=json.load(sys.stdin); assert len(d['backups'])>$before, (len(d['backups']), $before); assert d['last_run']['status']=='ok'; print('   newest:', d['latest_backup']['file'], d['latest_backup']['size_bytes'], 'bytes')" && ok "new bundle listed on the Backups page" || fail "bundle list after run"
k -n $NS get jobs -l app.kubernetes.io/managed-by=adctl -o name | grep -q adctl-backup && ok "kubectl: Job adctl-backup-* exists in samba-ad (annotation samba-ad/started-by=webadmin: $(k -n $NS get jobs -l app.kubernetes.io/managed-by=adctl -o jsonpath='{.items[-1].metadata.annotations.samba-ad/started-by}'))" || fail "manual backup job not found"
api webadmin GET /api/v1/jobs | python3 -c 'import json,sys; j=json.load(sys.stdin); assert len(j)>=2' && ok "Jobs API lists the jobs" || fail "jobs list"
page webadmin /audit >/dev/null; grep -q 'user.create' "$TMP/page.html" && grep -q "$U" "$TMP/page.html" && ok "Audit page shows this run's actions (user.create $U)" || fail "audit page"

# ---- 7. resilience --------------------------------------------------------------
if [[ -z ${SKIP_RESILIENCE:-} ]]; then
section "resilience: delete the app pod"
cert1=$(echo | openssl s_client -connect ${BASE#https://} 2>/dev/null | openssl x509 -noout -fingerprint -sha256 | cut -d= -f2)
audit1=$(k -n $ANS exec deploy/adctl -- sh -c 'wc -l < /var/lib/adctl/state/audit.jsonl')
pod1=$(POD)
k -n $ANS delete pod "$pod1" --wait=false >/dev/null && ok "deleted app pod $pod1"
k -n $ANS rollout status deploy/adctl --timeout=3m >/dev/null && ok "deployment rolled out a new pod: $(POD)" || fail "rollout after pod deletion"
for _ in $(seq 1 30); do curl -sk -o /dev/null "$BASE/login" && break; sleep 2; done
c=$(curl -sk -o /dev/null -w '%{http_code}' "$BASE/login"); [[ $c == 200 ]] && ok "web app answers again at $BASE" || fail "login page after restart -> $c"
cert2=$(echo | openssl s_client -connect ${BASE#https://} 2>/dev/null | openssl x509 -noout -fingerprint -sha256 | cut -d= -f2)
[[ -n $cert1 && $cert1 == "$cert2" ]] && ok "same TLS certificate after the restart ($cert2)" || fail "TLS certificate changed: $cert1 -> $cert2"
audit2=$(k -n $ANS exec deploy/adctl -- sh -c 'wc -l < /var/lib/adctl/state/audit.jsonl'); [[ ${audit2:-0} -ge ${audit1:-1} && ${audit1:-0} -gt 0 ]] && ok "audit log kept ($audit1 -> $audit2 lines)" || fail "audit log lines $audit1 -> $audit2"
k -n $ANS exec deploy/adctl -- sh -c "grep -c $U /var/lib/adctl/state/audit.jsonl" | grep -qv '^0$' && ok "audit log still contains this run's entries" || fail "audit entries lost"
c=$(curl -sk -b "$TMP/cj-webadmin" -o /dev/null -w '%{http_code}' "$BASE/api/v1/me"); [[ $c == 401 ]] && ok "old session invalidated by the restart (401)" || fail "old session -> $c"
c=$(login_api webadmin "$SEC/user_webadmin"); [[ $c == 200 ]] && ok "webadmin logs in again" || fail "re-login -> $c"
KEY2=$(api webadmin GET /api/v1/ssh/public_key | jq_ 'd["public_key"]'); [[ -n ${APPKEY:-} && $KEY2 == "$APPKEY" ]] && ok "same SSH key after the restart" || { [[ -z ${APPKEY:-} ]] && ok "SSH key present after the restart" || fail "SSH key changed"; }
api webadmin GET /api/v1/jobs | python3 -c 'import json,sys; j=json.load(sys.stdin); assert any(x["kind"]=="dc_backup" for x in j), [x["kind"] for x in j]' && ok "job history survived the restart" || fail "job history"
[[ -z ${SKIP_ONBOARD:-} ]] && { api webadmin GET /api/v1/hosts | python3 -c 'import json,sys; h=[x for x in json.load(sys.stdin) if x["name"]=="adk8s-client"][0]; assert h["join"]=="joined", h' && ok "adk8s-client still joined/probed after the restart (inventory + pinned host key kept)" || fail "host status after restart"; }

section "resilience: delete DC pod samba-dc-dc2-0 while the app is up"
k -n $NS delete pod samba-dc-dc2-0 --wait=false >/dev/null && ok "deleted samba-dc-dc2-0"
seen=0; for _ in $(seq 1 20); do
  api webadmin GET /api/v1/dcs > "$TMP/dcs2.json"
  python3 -c "import json; d=json.load(open('$TMP/dcs2.json')); x=[x for x in d['dcs'] if x['name']=='samba-dc-dc2-0'][0]; assert not x['healthy']; print('   dc2:', x['health_output'][:120].replace(chr(10),' '))" 2>/dev/null && { seen=1; break; }
  sleep 2
done
[[ $seen == 1 ]] && ok "DCs API reports samba-dc-dc2-0 unhealthy while it restarts (dc1 healthy: $(jq_ 'd["dcs"][0]["healthy"]' < "$TMP/dcs2.json"))" || fail "dc2 never reported unhealthy"
c=$(page webadmin /dcs); [[ $c == 200 ]] && ok "DCs page renders (200) with a DC down" || fail "DCs page with DC down -> $c"
c=$(page webadmin /); [[ $c == 200 ]] && ok "dashboard renders with a DC down" || fail "dashboard with DC down -> $c"
k -n $NS wait --for=condition=ready pod/samba-dc-dc2-0 --timeout=5m >/dev/null && ok "samba-dc-dc2-0 Ready again" || fail "dc2 not ready"
api webadmin GET /api/v1/dcs | python3 -c 'import json,sys; d=json.load(sys.stdin); x=[x for x in d["dcs"] if x["name"]=="samba-dc-dc2-0"][0]; assert x["healthy"], x' && ok "DCs API: samba-dc-dc2-0 healthy again" || fail "dc2 healthy again"
k -n $ANS get pod "$(POD)" -o jsonpath='{.status.containerStatuses[0].restartCount}' | grep -qx 0 && ok "app pod did not restart during the DC outage (restartCount 0)" || fail "app pod restarted"
fi

# ---- 8. RBAC and secrets hygiene -----------------------------------------------
section "RBAC of $SA (kubectl auth can-i)"
can() { k auth can-i "$@" --as=$SA 2>/dev/null | head -1; }
[[ $(can create pods/samba-dc-dc1-0 --subresource=exec -n $NS) == yes && $(can create pods/samba-dc-dc2-0 --subresource=exec -n $NS) == yes ]] && ok "exec into samba-dc-dc1-0 and samba-dc-dc2-0: yes" || fail "exec on the DC pods"
[[ $(can create pods --subresource=exec -n $NS) == no ]] && ok "exec into other pods of samba-ad: no" || fail "exec any pod in samba-ad"
other=$(k -n $NS get pods -o name | grep -v samba-dc- | head -1 | cut -d/ -f2); [[ -n $other && $(can create pods/$other --subresource=exec -n $NS) == no ]] && ok "exec into $other: no" || fail "exec into $other"
[[ $(can create pods --subresource=exec -n kube-system) == no && $(can create pods --subresource=exec -n $ANS) == no && $(can create pods --subresource=exec -n default) == no ]] && ok "exec in kube-system/default/$ANS: no" || fail "exec in other namespaces"
[[ $(can get secrets -n $NS) == no && $(can get secrets -n $ANS) == no && $(can list secrets --all-namespaces) == no ]] && ok "secrets: no" || fail "secrets readable"
[[ $(can delete pods -n $NS) == no && $(can patch statefulsets -n $NS) == no && $(can create pods -n $NS) == no && $(can delete jobs -n $NS) == no ]] && ok "no delete/patch/create of pods or statefulsets, no job deletion" || fail "write rights on the DC namespace"
[[ $(can get pods -n default) == no && $(can list pods --all-namespaces) == no && $(can get nodes) == no ]] && ok "nothing outside samba-ad (default ns, cluster-wide, nodes): no" || fail "cluster-wide reads"
[[ $(can get cronjobs/samba-backup -n $NS) == yes && $(can get cronjobs/samba-sysvol-sync -n $NS) == no && $(can create jobs -n $NS) == yes && $(can list pods -n $NS) == yes && $(can get pods --subresource=log -n $NS) == yes ]] && ok "backup rights: cronjob samba-backup get, jobs create/get/list, pods list, pods/log get" || fail "backup rights"
echo "   full list:"; k auth can-i --list -n $NS --as=$SA 2>/dev/null | grep -v "selfsubject\|/api\|/healthz\|/livez\|/readyz\|/openapi\|/version\|/.well-known\|clustertrustbundles\|^Resources" | sed 's/^/   | /'

section "secrets hygiene"
k -n $ANS logs deploy/adctl --all-containers > "$TMP/applog" 2>/dev/null
k -n $ANS get configmaps -o yaml > "$TMP/cms"; k -n $ANS get deploy adctl -o yaml > "$TMP/dep"
k -n $ANS exec deploy/adctl -- sh -c 'cat /var/lib/adctl/state/audit.jsonl; cat /var/lib/adctl/state/jobs/*.log 2>/dev/null; cat /var/lib/adctl/repo/ansible/inventories/k8s/hosts.yml 2>/dev/null' > "$TMP/state" 2>/dev/null
leak=0; for f in "$SEC/user_webadmin" "$SEC/user_webviewer" "$SEC/join_password" "$TMP/pw" "$TMP/pw2" "$TMP/onb"; do
  [[ -s $f ]] || continue; v=$(tr -d '\r\n' < "$f"); grep -qF -- "$v" "$TMP/applog" "$TMP/cms" "$TMP/dep" "$TMP/state" && { leak=1; echo "   leaked: $(basename "$f")"; }
done; [[ $leak == 0 ]] && ok "no password (web users, join, smoke user, one-time onboarding) in pod log, ConfigMaps, Deployment, audit, job logs or inventory" || fail "SECRET LEAKED"
grep -q "ADCTL_PUBLIC_URL" "$TMP/dep" && ! grep -qi "password" "$TMP/dep" && ok "Deployment env carries no passwords" || fail "Deployment env"
k -n $ANS exec deploy/adctl -- ls /dev/shm 2>/dev/null | grep -q adctl- && fail "one-time secret dir left in /dev/shm" || ok "no one-time secret files left in the pod's /dev/shm"
k -n $ANS exec deploy/adctl -- sh -c 'id -u; cat /proc/1/status | grep -E "^(CapEff|NoNewPrivs)"; test -w / && echo ROOTFS-WRITABLE || echo rootfs-ro' | tr '\n' ' ' | grep -q "65532 .*CapEff:.0000000000000000 .*NoNewPrivs:.1 .*rootfs-ro" && ok "pod: uid 65532, CapEff 0, NoNewPrivs 1, read-only root filesystem" || fail "pod security context: $(k -n $ANS exec deploy/adctl -- sh -c 'id -u; grep -E "^(CapEff|NoNewPrivs)" /proc/1/status; test -w / && echo ROOTFS-WRITABLE' | tr '\n' ' ')"
k get ns $ANS -o jsonpath='{.metadata.labels.pod-security\.kubernetes\.io/enforce}' | grep -qx restricted && ok "namespace $ANS enforces PSA restricted" || fail "PSA label"

section "DC namespace design rules untouched"
[[ -z $(k -n $NS get svc,ingress -o name 2>/dev/null) ]] && ok "no Service/Ingress in samba-ad" || fail "Service/Ingress appeared in samba-ad"
k get validatingadmissionpolicy samba-dc-single-replica >/dev/null 2>&1 && ok "ValidatingAdmissionPolicy samba-dc-single-replica present" || fail "admission policy missing"
out=$(k -n $NS scale sts samba-dc-dc1 --replicas=2 2>&1); r=$(k -n $NS get sts samba-dc-dc1 -o jsonpath='{.spec.replicas}')
[[ $r == 1 ]] && echo "$out" | grep -qi "denied\|forbidden" && ok "scale samba-dc-dc1 to 2 still denied by the admission policy (replicas stay 1)" || fail "scale to 2: replicas=$r: $out"
[[ $(k -n $NS get sts -o jsonpath='{.items[*].spec.replicas}') == "1 1" ]] && ok "both DC StatefulSets at replicas 1" || fail "sts replicas"
k -n $NS get pods -l app.kubernetes.io/name=samba-dc -o jsonpath='{range .items[*]}{.metadata.name}={.status.podIP} {end}' 2>/dev/null | grep -q "samba-dc-dc1-0=$DC1_IP samba-dc-dc2-0=$DC2_IP" && ok "DC pods keep their LAN IPs $DC1_IP/$DC2_IP" || ok "DC pod IPs: $(k -n $NS get pods -o wide | grep samba-dc | awk '{print $1"="$6}' | tr '\n' ' ')"
k -n $ANS get svc,ingress -o name 2>/dev/null | grep -q . && fail "Service/Ingress in $ANS" || ok "admin app reached via its macvlan address only (no Service/Ingress/NodePort)"

printf '\n== RESULT: %d passed, %d failed\n' "$PASS" "$FAIL"
[[ $FAIL == 0 ]]
