#!/bin/bash
# adctl-server smoke/integration test against the running service and the
# Podman lab. Exercises auth, roles, CSRF, identity mutations, policy
# edit→preview→apply→revert, host join (client4), backup job and audit hygiene.
#
#   admin/tests/smoke.sh [https://10.0.11.14:8443]
#
# Lab passwords are read from tests/lab/state/user_<name> and only ever
# travel via stdin/files; nothing secret is printed. Set KEEP=1 to leave the
# smoke user/group and client4 in place afterwards.
set -uo pipefail

BASE=${1:-https://10.0.11.14:8443}
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../.." && pwd)
STATE=$ROOT/tests/lab/state
ADMIN_STATE=${ADCTL_STATE_DIR:-$ROOT/admin/state}
DOMAIN=ad.example.com
REALM=AD.EXAMPLE.COM
# unique per run: SSSD on the clients keeps stale state for re-used names
RUN_TAG=$(date +%H%M%S)
SMOKE_USER=adctlsmoke$RUN_TAG
SMOKE_GROUP=linux-adctl-smoke-$RUN_TAG
CLIENT4_IP=10.89.250.24
TMP=$(mktemp -d)
chmod 700 "$TMP"
trap 'rm -rf "$TMP"' EXIT

PASS=0; FAIL=0
ok()   { PASS=$((PASS+1)); printf '  ok   %s\n' "$*"; }
fail() { FAIL=$((FAIL+1)); printf '  FAIL %s\n' "$*"; }
check() { # desc cmd...
  local d=$1; shift
  if "$@" >/dev/null 2>&1; then ok "$d"; else fail "$d"; fi
}
section() { printf '\n== %s\n' "$*"; }

# A random password for the smoke user; lives only in this file.
python3 -c 'import secrets,string; a=string.ascii_letters+string.digits; print("Smoke-"+"".join(secrets.choice(a) for _ in range(16))+"-7q")' > "$TMP/smoke_pw"
chmod 600 "$TMP/smoke_pw"

# ---- HTTP helpers --------------------------------------------------------------
# login_api NAME PWFILE -> cookie jar $TMP/cj-NAME, csrf in $TMP/csrf-NAME; prints http code
login_api() {
  local name=$1 pwfile=$2
  python3 -c 'import json,sys; print(json.dumps({"username": sys.argv[1], "password": open(sys.argv[2]).read().rstrip("\r\n")}))' "$name" "$pwfile" \
    | curl -sk -c "$TMP/cj-$name" -o "$TMP/login-$name.json" -w '%{http_code}' -H 'content-type: application/json' -d @- "$BASE/api/v1/login"
  python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("csrf_token",""))' "$TMP/login-$name.json" > "$TMP/csrf-$name" 2>/dev/null || true
}
# api NAME METHOD PATH [JSON-BODY] -> body on stdout, code in $CODE
api() {
  local name=$1 method=$2 path=$3 body=${4:-}
  local args=(-sk -b "$TMP/cj-$name" -X "$method" -H "X-CSRF-Token: $(cat "$TMP/csrf-$name")" -H 'content-type: application/json' -o "$TMP/out" -w '%{http_code}')
  if [[ -n $body ]]; then args+=(-d "$body"); fi
  CODE=$(curl "${args[@]}" "$BASE$path")
  cat "$TMP/out"
}
jq_() { python3 -c "import json,sys; d=json.load(sys.stdin); print($1)" 2>/dev/null; }
# wait_job NAME ID -> prints final status
wait_job() {
  local name=$1 id=$2 st
  for _ in $(seq 1 400); do
    st=$(api "$name" GET "/api/v1/jobs/$id" | jq_ 'd["status"]')
    [[ $st == running ]] || { echo "$st"; return; }
    sleep 3
  done
  echo timeout
}
# start_job NAME PATH -> prints job id; CODE set
start_job() { api "$1" POST "$2" > "$TMP/job.json"; jq_ 'd["job"]["id"]' < "$TMP/job.json"; }
job_tail() { api alice GET "/api/v1/jobs/$1" | python3 -c 'import json,sys; [print("   | "+l) for l in json.load(sys.stdin)["output"][-'"${2:-6}"':]]'; }

# ---- 1. authentication and authorization ---------------------------------------
section "auth: $BASE"
code=$(curl -sk -o /dev/null -w '%{http_code}' "$BASE/api/v1/users"); [[ $code == 401 ]] && ok "unauthenticated API -> 401" || fail "unauthenticated API -> $code"
code=$(curl -sk -o /dev/null -w '%{http_code}' "$BASE/users"); [[ $code == 303 ]] && ok "unauthenticated page -> redirect to /login" || fail "unauthenticated page -> $code"
code=$(login_api bob "$STATE/user_bob"); [[ $code == 403 ]] && ok "bob (no adctl group) rejected 403" || fail "bob login -> $code"
echo wrong-password > "$TMP/bad"; code=$(login_api erin "$TMP/bad"); [[ $code == 401 ]] && ok "bad password -> 401" || fail "bad password -> $code"
code=$(login_api alice "$STATE/user_alice"); [[ $code == 200 && $(jq_ 'd["role"]' < "$TMP/login-alice.json") == admin ]] && ok "alice logs in as admin" || fail "alice login -> $code"
code=$(login_api carol "$STATE/user_carol"); [[ $code == 200 && $(jq_ 'd["role"]' < "$TMP/login-carol.json") == viewer ]] && ok "carol logs in as viewer" || fail "carol login -> $code"
# HTML form login: the page issues a pre-session CSRF token (signed adctl_login
# cookie + hidden field); a POST without it is refused (login CSRF).
tr -d '\r\n' < "$STATE/user_alice" | curl -sk -c "$TMP/cj-form" -o /dev/null -w '%{http_code} %{redirect_url}\n' --data-urlencode "username=alice" --data-urlencode "password@-" "$BASE/login" > "$TMP/form"
grep -q '^303 .*/login?err=.*expired' "$TMP/form" && ok "HTML form login without login token -> refused (login CSRF)" || fail "form login without token: $(cat "$TMP/form")"
curl -sk -c "$TMP/cj-form" -o "$TMP/login.html" "$BASE/login"
LOGIN_TOKEN=$(grep -o 'name="login_csrf" value="[0-9a-f]*"' "$TMP/login.html" | grep -o '[0-9a-f]\{32\}')
grep -q 'adctl_login' "$TMP/cj-form" && [[ -n $LOGIN_TOKEN ]] && ok "login page sets adctl_login cookie and hidden login_csrf field" || fail "login page token missing"
tr -d '\r\n' < "$STATE/user_alice" | curl -sk -b "$TMP/cj-form" -o /dev/null -w '%{http_code} %{redirect_url}\n' --data-urlencode "username=alice" --data-urlencode "password@-" --data-urlencode "login_csrf=deadbeef" "$BASE/login" > "$TMP/form"
grep -q '^303 .*/login?err=' "$TMP/form" && ok "HTML form login with a wrong login token -> refused" || fail "form login wrong token: $(cat "$TMP/form")"
tr -d '\r\n' < "$STATE/user_alice" | curl -sk -b "$TMP/cj-form" -c "$TMP/cj-form" -o /dev/null -w '%{http_code} %{redirect_url}\n' --data-urlencode "username=alice" --data-urlencode "password@-" --data-urlencode "login_csrf=$LOGIN_TOKEN" "$BASE/login" > "$TMP/form"
grep -q '^303 .*:8443/$' "$TMP/form" && ok "HTML form login with the token redirects to the dashboard (/)" || fail "HTML form login: $(cat "$TMP/form")"
# the JSON API login is CSRF-safe by content type: a form body is not accepted
code=$(tr -d '\r\n' < "$STATE/user_alice" | curl -sk -o /dev/null -w '%{http_code}' --data-urlencode "username=alice" --data-urlencode "password@-" "$BASE/api/v1/login"); [[ $code == 415 ]] && ok "API login with a form body -> 415 (JSON only)" || fail "API login form body -> $code"
FORM_CSRF=$(curl -sk -b "$TMP/cj-form" "$BASE/api/v1/me" | jq_ 'd["csrf_token"]')
code=$(curl -sk -b "$TMP/cj-form" -o /dev/null -w '%{http_code}' --data-urlencode "name=linux-nocsrf" "$BASE/groups"); [[ $code == 403 ]] && ok "form POST without CSRF token -> 403" || fail "form POST without CSRF -> $code"
code=$(curl -sk -b "$TMP/cj-alice" -o /dev/null -w '%{http_code}' -H 'content-type: application/json' -d '{"name":"linux-nocsrf"}' "$BASE/api/v1/groups"); [[ $code == 403 ]] && ok "API POST without X-CSRF-Token -> 403" || fail "API POST without CSRF -> $code"
api carol GET /api/v1/users >/dev/null; [[ $CODE == 200 ]] && ok "viewer can read users" || fail "viewer read -> $CODE"
api carol POST /api/v1/groups '{"name":"linux-viewer-try"}' >/dev/null; [[ $CODE == 403 ]] && ok "viewer mutation (API) -> 403" || fail "viewer mutation -> $CODE"
code=$(curl -sk -b "$TMP/cj-carol" -o /dev/null -w '%{http_code}' --data-urlencode "csrf=$(cat "$TMP/csrf-carol")" --data-urlencode "name=linux-viewer-try" "$BASE/groups"); [[ $code == 403 ]] && ok "viewer mutation (form) -> 403" || fail "viewer form mutation -> $code"
n=$(curl -sk -b "$TMP/cj-carol" "$BASE/users" | grep -c 'Create user'); [[ $n == 0 ]] && ok "viewer page hides write forms" || fail "viewer page shows write forms"
for p in users groups policy permissions servers servers/windows/new dcs dcs/backups jobs audit help help/windows help/backups; do
  code=$(curl -sk -b "$TMP/cj-alice" -o /dev/null -w '%{http_code}' "$BASE/$p"); [[ $code == 200 ]] && ok "page /$p renders" || fail "page /$p -> $code"
done

# ---- 1b. permissions by group + in-app help -------------------------------------
section "group permissions & help"
for who in alice carol; do
  for p in /permissions /permissions/linux-admins-production '/permissions?q=admins' /help /help/getting-started /help/how-to /help/troubleshooting /api/v1/permissions /api/v1/permissions/linux-admins-production; do
    code=$(curl -sk -b "$TMP/cj-$who" -o "$TMP/out" -w '%{http_code}' "$BASE$p"); [[ $code == 200 ]] && ok "$who: $p -> 200" || fail "$who: $p -> $code"
  done
done
curl -sk -b "$TMP/cj-alice" "$BASE/permissions/linux-admins-production" > "$TMP/perm.html"
grep -q 'full sudo' "$TMP/perm.html" && grep -q 'access_policy.production.sudo\[0\]' "$TMP/perm.html" && grep -q '>client1<' "$TMP/perm.html" && grep -q '>client2<' "$TMP/perm.html" && ! grep -q '>client3<' "$TMP/perm.html" \
  && ok "HTML: linux-admins-production shows full sudo on client1/client2 with the policy key, not client3" || fail "HTML permissions detail content"
grep -q 'Not a login group' "$TMP/perm.html" && ok "HTML: detail says the admins group is not a login group by itself" || fail "HTML: login note missing"
api alice GET /api/v1/permissions/linux-admins-production > "$TMP/perm.json"
python3 -c "import json; g=json.load(open('$TMP/perm.json')); assert g['sudo_level']=='full' and g['in_ad'] and g['gid']>=200000, g; s=g['sudo'][0]; assert s['runas']=='ALL' and s['commands']==['ALL'] and s['hosts']==['client1','client2'] and s['source']=='access_policy.production.sudo[0]', s; assert 'client3' not in g['login_hosts'] and all('client3' not in r['hosts'] for r in g['sudo']); assert any(m['name']=='alice' for m in g['members'])" \
  && ok "API: sudo ALL as ALL on client1/client2, no rights on client3, alice is a member" || fail "API permissions content: $(cut -c1-300 "$TMP/perm.json")"
api alice GET /api/v1/permissions > "$TMP/perms.json"
python3 -c "import json; r=json.load(open('$TMP/perms.json')); names={g['name'] for g in r['groups']}; assert {'linux-login-all','linux-login-production','linux-admins-production','linux-app-readers','linux-app-writers','linux-identity-admins','linux-identity-viewers','linux-users'} <= names, names; assert r['admin_group']=='linux-identity-admins'; la=[g for g in r['groups'] if g['name']=='linux-login-all'][0]; assert la['login_hosts']==['client1','client2','client3'] and la['login'][0]['all_clients'], la; rd=[g for g in r['groups'] if g['name']=='linux-app-readers'][0]; assert rd['directories'][0]['access']=='ro' and rd['directories'][0]['acl_perms']=='rx', rd; ia=[g for g in r['groups'] if g['name']=='linux-identity-admins'][0]; assert ia['role']=='admin'" \
  && ok "API overview: login-all on every host via linux_clients, app-readers ro on /srv/app, identity-admins role admin" || fail "API permissions overview"
python3 -c "import json; r=json.load(open('$TMP/perms.json')); hs={g['name']: g['login_hosts'] for g in r['groups']}; assert hs['linux-login-production']==['client1','client2'] and hs['linux-admins-production']==[]" && ok "API overview: login-production on production hosts only; admins group grants no login" || fail "API login hosts"
# the per-group view agrees with the per-host effective policy on the live data
api alice GET /api/v1/policy > "$TMP/pol.json"
python3 -c "
import json
r=json.load(open('$TMP/perms.json')); p=json.load(open('$TMP/pol.json'))
for h in p['hosts']:
    eff=h['effective']['Ok']
    for g in r['groups']:
        assert (g['name'] in eff['login_groups']) == (h['host'] in g['login_hosts']), (h['host'], g['name'])
        assert sorted((s['runas'],tuple(s['commands'])) for s in eff['sudo'] if s['group']==g['name']) == sorted((s['runas'],tuple(s['commands'])) for s in g['sudo'] if h['host'] in s['hosts']), (h['host'], g['name'])
" && ok "cross-check: per-group login/sudo agree with the effective policy of every host" || fail "cross-check per-group vs per-host"
api alice GET /api/v1/permissions/nosuchgroup >/dev/null; [[ $CODE == 404 ]] && ok "unknown group (API) -> 404" || fail "unknown group API -> $CODE"
code=$(curl -sk -b "$TMP/cj-alice" -o /dev/null -w '%{http_code}' "$BASE/permissions/nosuchgroup"); [[ $code == 404 ]] && ok "unknown group (HTML) -> 404" || fail "unknown group HTML -> $code"
code=$(curl -sk -b "$TMP/cj-alice" -o /dev/null -w '%{http_code}' "$BASE/permissions/Bad%20Name"); [[ $code == 404 ]] && ok "invalid group name -> 404" || fail "invalid group name -> $code"
curl -sk -b "$TMP/cj-alice" "$BASE/permissions?q=admins-production" | grep -o 'data-name="[^"]*"' > "$TMP/rows"
python3 -c "
rows=[l.split('\"')[1] for l in open('$TMP/rows')]
assert rows, 'no rows'
assert all('admins-production' in r for r in rows), rows
assert any(r.startswith('linux-admins-production ') for r in rows), rows
assert not any(r.startswith('linux-users ') for r in rows), rows
" && ok "?q=admins-production filters the overview server-side ($(wc -l < "$TMP/rows") row(s), all matching)" || fail "?q filter rows: $(tr '\n' ' ' < "$TMP/rows")"
n=$(curl -sk -b "$TMP/cj-alice" "$BASE/permissions" | grep -c 'data-filter-row'); [[ $n -ge 8 ]] && ok "overview lists $n groups" || fail "overview rows: $n"
curl -sk -b "$TMP/cj-carol" "$BASE/permissions/linux-admins-production" > "$TMP/permv.html"
grep -q 'Only administrators can edit the policy' "$TMP/permv.html" && ! grep -q 'Open the Policy page' "$TMP/permv.html" && ok "viewer sees the policy keys without the edit link" || fail "viewer permissions page"
code=$(curl -sk -b "$TMP/cj-alice" -o /dev/null -w '%{http_code}' "$BASE/help/nosuch"); [[ $code == 404 ]] && ok "unknown help page -> 404" || fail "unknown help page -> $code"
curl -sk -b "$TMP/cj-carol" "$BASE/help/how-to" > "$TMP/help.html"
grep -q 'id="create-a-user"' "$TMP/help.html" && grep -q 'id="disable-a-user-and-what-they-see"' "$TMP/help.html" && grep -q 'reveal_before_password' "$TMP/help.html" && ok "help: how-to page has the expected anchors and content" || fail "help content"
grep -q 'href="/help/how-to#create-a-user"' <(curl -sk -b "$TMP/cj-alice" "$BASE/users") && ok "Users page header links to its help topic" || fail "contextual help link missing on /users"
curl -sk -b "$TMP/cj-alice" "$BASE/help" > "$TMP/gs.html"
grep -q '<video controls preload="metadata" poster="/static/media/adctl-tour.png"' "$TMP/gs.html" && grep -q 'Transcript of the narration' "$TMP/gs.html" && ok "getting-started embeds the tour video with poster and transcript" || fail "video embed"
grep -q '<track kind="captions" src="/static/media/adctl-tour.vtt" srclang="en"' "$TMP/gs.html" && ok "video has a captions track" || fail "captions track missing"
n=$(grep -c '<li>' <(sed -n '/<ol class="transcript">/,/<\/ol>/p' "$TMP/gs.html")); e=$(python3 -c 'import json,sys; print(len(json.load(open(sys.argv[1]))["scenes"]))' "$ROOT/admin/tests/tour-narration.json")
[[ $n == "$e" && $n -ge 10 ]] && ok "transcript has one line per narration scene ($n)" || fail "transcript lines: $n, narration scenes: $e"
ct=$(curl -sk -b "$TMP/cj-alice" -o "$TMP/tour.webm" -w '%{content_type} %{http_code}' "$BASE/static/media/adctl-tour.webm"); sz=$(stat -c %s "$TMP/tour.webm")
[[ $ct == "video/webm 200" && $sz -gt 100000 && $sz -lt 15000000 ]] && ok "tour video served as video/webm ($((sz/1000)) kB)" || fail "tour video: $ct $sz bytes"
if command -v ffprobe >/dev/null; then
  streams=$(ffprobe -v error -show_entries stream=codec_type,codec_name -of csv=p=0 "$TMP/tour.webm" | tr '\n' ' '); dur=$(ffprobe -v error -show_entries format=duration -of csv=p=0 "$TMP/tour.webm" | cut -d. -f1)
  [[ $streams == *"vp9,video"* && $streams == *"opus,audio"* ]] && ok "served video has VP9 video and an Opus audio stream" || fail "streams: $streams"
  [[ $dur -ge 100 && $dur -le 180 ]] && ok "video length ${dur}s" || fail "video length ${dur}s"
else ok "ffprobe not installed: audio stream check skipped"; fi
ct=$(curl -sk -b "$TMP/cj-alice" -o "$TMP/tour.vtt" -w '%{content_type} %{http_code}' "$BASE/static/media/adctl-tour.vtt")
[[ $ct == "text/vtt; charset=utf-8 200" ]] && head -c 6 "$TMP/tour.vtt" | grep -q WEBVTT && ok "captions served as text/vtt ($(grep -c -- '-->' "$TMP/tour.vtt") cues)" || fail "captions: $ct"
code=$(curl -sk -o /dev/null -w '%{http_code}' "$BASE/static/media/adctl-tour.vtt"); [[ $code == 303 ]] && ok "captions need a session" || fail "unauthenticated captions -> $code"
code=$(curl -sk -b "$TMP/cj-alice" -H 'Range: bytes=0-99' -o /dev/null -w '%{http_code}' "$BASE/static/media/adctl-tour.webm"); [[ $code == 206 ]] && ok "video supports Range requests (206)" || fail "range -> $code"
code=$(curl -sk -o /dev/null -w '%{http_code}' "$BASE/static/media/adctl-tour.webm"); [[ $code == 303 ]] && ok "video needs a session (unauthenticated -> login redirect)" || fail "unauthenticated video -> $code"
curl -skI -b "$TMP/cj-alice" "$BASE/help" | grep -qi "content-security-policy:.*media-src 'self'" && ok "CSP allows media from self only" || fail "CSP media-src"
grep -q '<script' <(curl -sk -b "$TMP/cj-alice" "$BASE/help/security" | sed 's#<script src="/static/[a-z]*\.js"[^>]*></script>##g') && fail "help page contains an inline script" || ok "help pages contain no inline scripts"

# ---- 2. users and groups -------------------------------------------------------
section "users & groups"
api alice POST /api/v1/groups "{\"name\":\"$SMOKE_GROUP\",\"description\":\"adctl smoke test\"}" >/dev/null; [[ $CODE == 201 ]] && ok "create group $SMOKE_GROUP" || fail "create group -> $CODE $(cat "$TMP/out")"
api alice POST /api/v1/groups '{"name":"Bad Name"}' >/dev/null; [[ $CODE == 400 ]] && ok "invalid group name rejected" || fail "invalid group name -> $CODE"
python3 -c 'import json,sys; print(json.dumps({"name": sys.argv[1], "password": open(sys.argv[2]).read().strip(), "given": "Smoke", "surname": "Test"}))' "$SMOKE_USER" "$TMP/smoke_pw" > "$TMP/cu.json"
api alice POST /api/v1/users "$(cat "$TMP/cu.json")" >/dev/null; [[ $CODE == 201 ]] && ok "create user $SMOKE_USER" || fail "create user -> $CODE $(cat "$TMP/out")"
api alice POST /api/v1/users "$(cat "$TMP/cu.json")" >/dev/null; [[ $CODE == 409 ]] && ok "duplicate user -> 409" || fail "duplicate user -> $CODE"
api alice POST "/api/v1/groups/$SMOKE_GROUP/members" "{\"member\":\"$SMOKE_USER\"}" >/dev/null; [[ $CODE == 200 ]] && ok "add $SMOKE_USER to $SMOKE_GROUP" || fail "add member -> $CODE"
podman exec dc1 adposix --json show "$SMOKE_USER" > "$TMP/show.json"
check "adposix show: user has uidNumber and is in $SMOKE_GROUP" python3 -c "import json,sys; d=json.load(open('$TMP/show.json'))['object']; assert int(d['uidNumber'])>=200000; assert any('CN=$SMOKE_GROUP,' in m for m in d['memberOf'])"
# client1 is bound to dc2: wait until the new membership has replicated there,
# then drop client1's SSSD cache (it may hold an incomplete initgroups result or
# a stale entry for the same names from a previous run) and look the user up.
for _ in $(seq 1 30); do
  podman exec dc2 ldbsearch -H /var/lib/samba/private/sam.ldb "(sAMAccountName=$SMOKE_USER)" memberOf 2>/dev/null | grep -q "CN=$SMOKE_GROUP," && break; sleep 2
done
podman exec client1 sss_cache -E >/dev/null 2>&1 || true
for _ in $(seq 1 12); do podman exec client1 id "$SMOKE_USER" > "$TMP/id" 2>&1 && grep -q "($SMOKE_GROUP)" "$TMP/id" && break; sleep 5; done
grep -q "($SMOKE_GROUP)" "$TMP/id" && ok "client1: id $SMOKE_USER shows $SMOKE_GROUP" || fail "client1 id: $(cat "$TMP/id")"
api alice POST "/api/v1/users/$SMOKE_USER/disable" >/dev/null; [[ $CODE == 200 ]] && ok "disable user" || fail "disable -> $CODE"
podman exec dc1 adposix --json show "$SMOKE_USER" | jq_ 'd["object"]["disabled"]' | grep -q True && ok "AD shows account disabled" || fail "AD does not show disabled"
api alice POST "/api/v1/users/$SMOKE_USER/enable" >/dev/null; [[ $CODE == 200 ]] && ok "enable user" || fail "enable -> $CODE"
python3 -c 'import secrets,string; a=string.ascii_letters+string.digits; print("Smoke-"+"".join(secrets.choice(a) for _ in range(16))+"-2z")' > "$TMP/smoke_pw2"; chmod 600 "$TMP/smoke_pw2"
python3 -c 'import json,sys; print(json.dumps({"password": open(sys.argv[1]).read().strip()}))' "$TMP/smoke_pw2" > "$TMP/sp.json"
api alice POST "/api/v1/users/$SMOKE_USER/password" "$(cat "$TMP/sp.json")" >/dev/null; [[ $CODE == 200 ]] && ok "reset password" || fail "reset password -> $CODE $(cat "$TMP/out")"
podman exec -i -e KRB5CCNAME=MEMORY:smoke dc1 kinit "$SMOKE_USER@$REALM" < "$TMP/smoke_pw2" >/dev/null 2>&1 && ok "kinit with the new password succeeds" || fail "kinit with new password failed"
podman exec -i -e KRB5CCNAME=MEMORY:smoke dc1 kinit "$SMOKE_USER@$REALM" < "$TMP/smoke_pw" >/dev/null 2>&1 && fail "old password still works" || ok "old password no longer works"
api alice POST "/api/v1/users/$SMOKE_USER/password" '{"password":"abc"}' >/dev/null; [[ $CODE == 400 ]] && ok "too-short password rejected by AD policy (400)" || fail "short password -> $CODE"
cp "$TMP/smoke_pw2" "$TMP/smoke_pw"

# ---- 3. policy edit -> preview -> apply -> verify -> revert --------------------
section "policy"
api alice GET /api/v1/policy > "$TMP/policy0.json"; [[ $CODE == 200 ]] && ok "GET policy" || fail "GET policy -> $CODE"
python3 - "$TMP/policy0.json" "$SMOKE_GROUP" > "$TMP/policy1.json" <<'EOF'
import json, sys
p = json.load(open(sys.argv[1]))["policy"]
p["access_policy"]["staging"]["login_groups"].append(sys.argv[2])
print(json.dumps(p))
EOF
python3 -c 'import json,sys; print(json.dumps(json.load(open(sys.argv[1]))["policy"]))' "$TMP/policy0.json" > "$TMP/policy_orig.json"
# ssh as the smoke user from client1 to client3 (staging): denied before the change
ssh_check() { # user target -> prints "allowed"/"denied"
  podman exec client1 mkdir -p /root/pw >/dev/null 2>&1
  podman cp "$TMP/smoke_pw" "client1:/root/pw/$1" >/dev/null && podman exec client1 chmod 600 "/root/pw/$1"
  if podman exec -e PWFILE=/root/pw/$1 -e SSH_ASKPASS=/usr/local/bin/askpass-file -e SSH_ASKPASS_REQUIRE=force -e DISPLAY=none client1 \
      sh -c "setsid -w ssh -q -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o PubkeyAuthentication=no -o GSSAPIAuthentication=no \
        -o NumberOfPasswordPrompts=1 -o ConnectTimeout=10 -o PreferredAuthentications=password,keyboard-interactive $1@$2.$DOMAIN id < /root/pw/$1" >/dev/null 2>&1; then
    echo allowed; else echo denied; fi
  podman exec client1 rm -f "/root/pw/$1" >/dev/null 2>&1
}
[[ $(ssh_check "$SMOKE_USER" client3) == denied ]] && ok "before: $SMOKE_USER cannot ssh to client3" || fail "before: $SMOKE_USER could already ssh to client3"
api alice PUT /api/v1/policy '{"access_policy":{"staging":{"directories":[{"path":"/etc","group":"linux-login-all"}]}}}' >/dev/null; [[ $CODE == 400 ]] && ok "policy with system path rejected (400)" || fail "bad policy -> $CODE"
api alice PUT /api/v1/policy '{"access_policy":{"staging":{"sudo":[{"group":"linux-login-all","commands":["systemctl"]}]}}}' >/dev/null; [[ $CODE == 400 ]] && ok "policy with relative sudo command rejected (400)" || fail "bad sudo -> $CODE"
api alice PUT /api/v1/policy "$(cat "$TMP/policy1.json")" > "$TMP/pv.json"; [[ $CODE == 200 ]] && ok "PUT policy: $SMOKE_GROUP added to staging login_groups" || fail "PUT policy -> $CODE $(cat "$TMP/out")"
head -1 "$ROOT/ansible/inventories/lab/group_vars/all/access_policy.yml" | grep -q '^# THE Linux access policy' && ok "YAML header comment preserved" || fail "YAML header lost"
[[ -L $ROOT/ansible/inventories/lab/group_vars/all/access_policy.yml ]] && ok "lab policy symlink kept (written through to the example file)" || fail "symlink replaced by a regular file"
[[ $(stat -c %a "$(readlink -f "$ROOT/ansible/inventories/lab/group_vars/all/access_policy.yml")") == 644 ]] && ok "policy file mode preserved (0644)" || fail "policy file mode changed"
grep -q "$SMOKE_GROUP" "$ROOT/ansible/inventories/lab/group_vars/all/access_policy.yml" && ok "access_policy.yml contains the new group" || fail "YAML not updated"
api alice GET /api/v1/policy/effective/client3 | jq_ '" ".join(d["effective"]["Ok"]["login_groups"])' | grep -q "$SMOKE_GROUP" && ok "effective policy for client3 includes $SMOKE_GROUP" || fail "effective policy missing group"
JID=$(start_job alice /api/v1/policy/preview); CODE=$(curl -sk -b "$TMP/cj-alice" -o /dev/null -w '%{http_code}' "$BASE/api/v1/jobs/$JID"); [[ $CODE == 200 && -n $JID ]] && ok "preview job started ($JID)" || fail "preview job not started: $(cat "$TMP/job.json")"
api alice POST /api/v1/policy/preview >/dev/null; [[ $CODE == 409 ]] && ok "second ansible job while running -> 409" || fail "concurrent job -> $CODE"
st=$(wait_job alice "$JID"); [[ $st == succeeded ]] && ok "preview (ansible --check --diff) succeeded" || { fail "preview $st"; job_tail "$JID" 15; }
api alice GET "/api/v1/jobs/$JID" | python3 -c "import json,sys; o='\n'.join(json.load(sys.stdin)['output']); assert '$SMOKE_GROUP' in o and 'client3' in o" && ok "preview output shows the sssd.conf diff for client3" || fail "preview output lacks the diff"
timeout 30 curl -skN -b "$TMP/cj-alice" "$BASE/api/v1/jobs/$JID/events" > "$TMP/sse" 2>/dev/null; grep -q '^event: done' "$TMP/sse" && ok "SSE stream replays output and ends with done" || fail "SSE stream"
before=$(git -C "$ROOT" rev-parse HEAD)
JID=$(start_job alice /api/v1/policy/apply); st=$(wait_job alice "$JID"); [[ $st == succeeded ]] && ok "apply job succeeded ($JID)" || { fail "apply $st"; job_tail "$JID" 20; }
after=$(git -C "$ROOT" rev-parse HEAD)
[[ $before != "$after" ]] && git -C "$ROOT" show --stat --format='%s' HEAD | grep -q 'access_policy.yml' && [[ $(git -C "$ROOT" show --stat --format= HEAD | grep -c '|') == 1 ]] && ok "git commit contains only access_policy.yml: $(git -C "$ROOT" log -1 --format=%s)" || fail "git commit missing or touches other files"
podman exec client3 grep -E '^simple_allow_groups' /etc/sssd/sssd.conf | grep -q "$SMOKE_GROUP" && ok "client3 sssd.conf simple_allow_groups includes $SMOKE_GROUP" || fail "client3 sssd.conf not updated"
podman exec client1 grep -E '^simple_allow_groups' /etc/sssd/sssd.conf | grep -q "$SMOKE_GROUP" && fail "client1 (production) wrongly got the staging group" || ok "client1 (production) unchanged"
sleep 3
[[ $(ssh_check "$SMOKE_USER" client3) == allowed ]] && ok "after: $SMOKE_USER can ssh to client3 (new login group works)" || fail "after: $SMOKE_USER still cannot ssh to client3"
# revert
api alice PUT /api/v1/policy "$(cat "$TMP/policy_orig.json")" >/dev/null; [[ $CODE == 200 ]] && ok "policy reverted in YAML" || fail "revert PUT -> $CODE"
JID=$(start_job alice /api/v1/policy/apply); st=$(wait_job alice "$JID"); [[ $st == succeeded ]] && ok "revert apply succeeded" || { fail "revert apply $st"; job_tail "$JID" 20; }
podman exec client3 grep -E '^simple_allow_groups' /etc/sssd/sssd.conf | grep -q "$SMOKE_GROUP" && fail "client3 still has $SMOKE_GROUP" || ok "client3 sssd.conf reverted"
[[ -z $(git -C "$ROOT" status --porcelain -- ansible/inventories/) ]] && ok "inventory tree clean in git after revert commit" || fail "inventory tree has uncommitted changes: $(git -C "$ROOT" status --porcelain -- ansible/inventories/)"

# ---- 4. servers: add + join client4 -------------------------------------------
section "servers: client4"
if ! podman container exists client4; then
  podman run -d --name client4 --hostname client4.$DOMAIN --systemd=always --cap-add AUDIT_WRITE,AUDIT_CONTROL \
    --network adlab --ip $CLIENT4_IP --dns 10.89.250.10 --dns 10.89.250.11 --dns-search $DOMAIN localhost/adlab-client:rocky9 >/dev/null \
    && ok "client4 container started ($CLIENT4_IP)" || fail "could not start client4"
  sleep 5
else
  ok "client4 container already exists"
fi
api alice GET /api/v1/hosts | python3 -c "import json,sys; hs=json.load(sys.stdin); assert all(h['join']=='joined' for h in hs if h['name']!='client4'), hs; assert all(h['probe']=='podman exec '+h['name'] and h['vars']['ansible_connection']=='containers.podman.podman' for h in hs if h['name']!='client4'), hs" && ok "existing lab hosts report joined, probed with podman exec (explicit ansible_connection)" || fail "existing hosts not all joined via podman"
api alice POST /api/v1/hosts '{"name":"client4","group":"staging","join":true}' > "$TMP/add.json"; [[ $CODE == 202 ]] && ok "client4 added to staging, join job started" || fail "add host -> $CODE $(cat "$TMP/out")"
grep -q 'client4' "$ROOT/ansible/inventories/lab/hosts.yml" && ok "hosts.yml contains client4" || fail "hosts.yml not updated"
JID=$(jq_ 'd["job"]["id"]' < "$TMP/add.json"); st=$(wait_job alice "$JID"); [[ $st == succeeded ]] && ok "join/configure job succeeded ($JID)" || { fail "join job $st"; job_tail "$JID" 25; }
podman exec client4 adcli testjoin --domain=$DOMAIN >/dev/null 2>&1 && ok "client4: adcli testjoin OK" || fail "client4: adcli testjoin failed"
api alice GET /api/v1/hosts | python3 -c "import json,sys; h=[x for x in json.load(sys.stdin) if x['name']=='client4'][0]; assert h['join']=='joined' and h['groups']==['linux_clients','staging'] and h['effective']['Ok']['login_groups']==['linux-login-all']" && ok "API shows client4 joined with staging policy" || fail "API host status for client4"
for _ in 1 2 3 4 5 6; do podman exec client4 id dave >/dev/null 2>&1 && break; sleep 5; done
podman exec client4 id dave >/dev/null 2>&1 && ok "client4 resolves AD user dave via SSSD" || fail "client4 cannot resolve dave"
git -C "$ROOT" log -1 --format=%s | grep -q 'client4' && ok "inventory change committed: $(git -C "$ROOT" log -1 --format=%s)" || fail "inventory commit missing"

# ---- 4b. onboarding a "real" machine over SSH ---------------------------------
# client4 is re-created with a second interface on the lab VLAN (10.0.11.2, outside
# the DHCP pool) and a non-root sudo user whose temporary password comes from a
# file via chpasswd on stdin. adctl then onboards it over SSH like a real server.
section "ssh onboarding (client4 via 10.0.11.2, non-root sudo user)"
SSH_IP=10.0.11.2
# the lab-container section above may have left client4 in the inventory if its job failed
api alice DELETE "/api/v1/hosts/client4?group=staging" >/dev/null 2>&1 || true
podman rm -f client4 >/dev/null 2>&1 || true
podman exec dc1 samba-tool computer delete client4 >/dev/null 2>&1 || true
podman run -d --name client4 --hostname client4.$DOMAIN --systemd=always --cap-add AUDIT_WRITE,AUDIT_CONTROL \
  --network adlab --ip $CLIENT4_IP --dns 10.89.250.10 --dns 10.89.250.11 --dns-search $DOMAIN localhost/adlab-client:rocky9 >/dev/null \
  && podman network connect --ip $SSH_IP lab-vlan11 client4 && ok "client4 re-created on adlab + lab-vlan11 ($SSH_IP)" || fail "client4 (vlan) start"
sleep 4
python3 -c 'import secrets,string; a=string.ascii_letters+string.digits; print("Onb-"+"".join(secrets.choice(a) for _ in range(16))+"-5k")' > "$TMP/onboard_pw"; chmod 600 "$TMP/onboard_pw"
podman exec client4 useradd -m -G wheel onboard >/dev/null 2>&1
python3 -c 'import sys; print("onboard:" + open(sys.argv[1]).read().strip())' "$TMP/onboard_pw" | podman exec -i client4 chpasswd && ok "temporary password set for client4 user onboard (chpasswd via stdin)" || fail "chpasswd"
podman exec client4 systemctl is-active sshd >/dev/null 2>&1 && ok "sshd active on client4" || fail "sshd not active on client4"
# the host may still hold a neighbor entry for the previous container at this IP
for _ in $(seq 1 20); do ssh-keyscan -T 5 -p 22 "$SSH_IP" 2>/dev/null | grep -q ssh-ed25519 && break; sleep 3; done
ssh-keyscan -T 5 -p 22 "$SSH_IP" 2>/dev/null | grep -q ssh-ed25519 && ok "client4 reachable over SSH at $SSH_IP" || fail "client4 not reachable at $SSH_IP"
# ensure a stale pinned key for 10.0.11.2 from an earlier run does not break TOFU
sed -i "/^\(\[\)\?$SSH_IP\b/d" "$ADMIN_STATE/ssh/known_hosts" 2>/dev/null || true
python3 -c 'import json,sys; print(json.dumps({"name":"client4","address":sys.argv[1],"port":22,"user":"onboard","auth":"password","password":open(sys.argv[2]).read().strip(),"groups":["staging"]}))' "$SSH_IP" "$TMP/onboard_pw" > "$TMP/ob.json"
api alice POST /api/v1/onboard "$(cat "$TMP/ob.json")" > "$TMP/ob1.json"; [[ $CODE == 201 ]] && ok "onboard start: host key scanned" || fail "onboard start -> $CODE $(cat "$TMP/out")"
OBID=$(jq_ 'd["id"]' < "$TMP/ob1.json")
jq_ 'd["state"]' < "$TMP/ob1.json" | grep -q awaiting_confirm && ok "state awaiting_confirm with $(jq_ 'len(d["fingerprints"])' < "$TMP/ob1.json") fingerprint(s)" || fail "unexpected state"
real_fp=$(podman exec client4 ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub | awk '{print $2}')
grep -q "$real_fp" "$TMP/ob1.json" && ok "shown fingerprint matches client4's ed25519 host key" || fail "fingerprint mismatch"
api alice POST "/api/v1/onboard/$OBID/confirm" > "$TMP/ob2.json"; [[ $CODE == 200 ]] && ok "confirm: key installed, OS detected, preflight run" || fail "confirm -> $CODE $(cat "$TMP/out")"
jq_ 'd["state"]' < "$TMP/ob2.json" | grep -q '^ready$' && ok "state ready" || { fail "state $(jq_ 'd["state"]' < "$TMP/ob2.json"): $(jq_ 'd["error"]' < "$TMP/ob2.json")"; python3 -c "import json; [print('   | '+l) for l in json.load(open('$TMP/ob2.json'))['log']]"; }
grep -q "$(grep -o 'ssh-ed25519 [A-Za-z0-9+/=]*' "$ADMIN_STATE/ssh/id_ed25519.pub")" <(podman exec client4 cat /home/onboard/.ssh/authorized_keys) && ok "adctl public key installed in onboard's authorized_keys" || fail "key not installed"
grep -q "^$SSH_IP " "$ADMIN_STATE/ssh/known_hosts" && ok "host key pinned in known_hosts" || fail "known_hosts not updated"
python3 -c "import json; o=json.load(open('$TMP/ob2.json')); os=o['os']; assert os['family']=='rhel' and os['package_manager']=='dnf' and os['id']=='rocky', os; assert o['uses_sudo'] is True; assert all(c['ok'] for c in o['preflight']), o['preflight']; assert len(o['preflight'])==3" && ok "Rocky/rhel/dnf detected, uses sudo, 3 preflight checks ok (SRV, time, ports)" || fail "detection/preflight content"
api alice POST "/api/v1/onboard/$OBID/join" > "$TMP/ob3.json"; [[ $CODE == 202 ]] && ok "join: inventory entry written, job started" || fail "join -> $CODE $(cat "$TMP/out")"
grep -A3 'client4:' "$ROOT/ansible/inventories/lab/hosts.yml" | grep -q "ansible_host: $SSH_IP" && ok "hosts.yml has client4 with ansible_host/ansible_user/known_hosts args" || fail "hosts.yml vars missing"
JID=$(jq_ 'd["job"]["id"]' < "$TMP/ob3.json"); st=$(wait_job alice "$JID"); [[ $st == succeeded ]] && ok "SSH join job (become via sudo) succeeded ($JID)" || { fail "ssh join job $st"; job_tail "$JID" 25; }
podman exec client4 adcli testjoin --domain=$DOMAIN >/dev/null 2>&1 && ok "client4: adcli testjoin OK after SSH onboarding" || fail "client4 testjoin failed"
api alice GET /api/v1/hosts > "$TMP/hosts.json"
python3 -c "import json; h=[x for x in json.load(open('$TMP/hosts.json')) if x['name']=='client4'][0]; assert h['join']=='joined' and h['effective']['Ok']['login_groups']==['linux-login-all'], h; assert h['probe']=='ssh onboard@$SSH_IP:22', h['probe']; assert h['vars']['ansible_user']=='onboard' and h['vars']['ansible_become']=='true'" && ok "Servers API: client4 joined via SSH probe (ssh onboard@$SSH_IP:22, sudo -n adcli testjoin)" || fail "client4 host status: $(python3 -c "import json; print([x for x in json.load(open('$TMP/hosts.json')) if x['name']=='client4'])" | cut -c1-400)"
podman exec client4 cat /etc/sudoers.d/40-adctl-join-probe 2>/dev/null | grep -qxF "onboard ALL=(root) NOPASSWD: /usr/sbin/adcli testjoin --domain\\=$DOMAIN" && ok "client4 has the narrow join-probe sudo rule (visudo-validated)" || fail "join-probe sudoers rule missing/wrong: $(podman exec client4 cat /etc/sudoers.d/40-adctl-join-probe 2>&1)"
grep -q "ssh-ed25519" "$ADMIN_STATE/ssh/known_hosts" && ssh -i "$ADMIN_STATE/ssh/id_ed25519" -o IdentitiesOnly=yes -o BatchMode=yes -o UserKnownHostsFile="$ADMIN_STATE/ssh/known_hosts" -o StrictHostKeyChecking=yes -o ConnectTimeout=10 -p 22 onboard@$SSH_IP "sudo -n /usr/sbin/adcli testjoin --domain=$DOMAIN" >/dev/null 2>&1 && ok "manual SSH probe as onboard with adctl's key and pinned host key succeeds" || fail "manual SSH probe failed"
# an unreachable SSH host is reported as such, not as an error page
podman exec client4 systemctl stop sshd >/dev/null 2>&1
api alice GET /api/v1/hosts | python3 -c "import json,sys; h=[x for x in json.load(sys.stdin) if x['name']=='client4'][0]; assert h['join']=='unreachable', h" && ok "sshd stopped on client4 -> join state unreachable" || fail "client4 unreachable state"
podman exec client4 systemctl start sshd >/dev/null 2>&1
ls /dev/shm/adctl-* >/dev/null 2>&1 && fail "tmpfs secret dir left behind" || ok "no one-time secret files left on tmpfs"
grep -rqF -- "$(tr -d '\r\n' < "$TMP/onboard_pw")" "$ADMIN_STATE/audit.jsonl" "$ADMIN_STATE"/jobs/*.log "$ROOT/ansible/inventories/lab/hosts.yml" && fail "ONBOARD PASSWORD LEAKED" || ok "one-time password not in audit/job logs/inventory"
# OS detection over SSH against a Debian host (client2, key auth as root; not joined again)
section "ssh onboarding: OS detection on client2 (Debian, key auth)"
podman exec -i client2 sh -c 'umask 077; mkdir -p /root/.ssh; cat >> /root/.ssh/authorized_keys' < "$ADMIN_STATE/ssh/id_ed25519.pub"
sed -i "/^\(\[\)\?10\.0\.11\.252\b/d" "$ADMIN_STATE/ssh/known_hosts" 2>/dev/null || true
api alice POST /api/v1/onboard '{"name":"client2ssh","address":"10.0.11.252","port":22,"user":"root","auth":"key","groups":["staging"]}' > "$TMP/obd.json"; [[ $CODE == 201 ]] && ok "client2: host key scanned" || fail "client2 onboard start -> $CODE $(cat "$TMP/out")"
OBD=$(jq_ 'd["id"]' < "$TMP/obd.json")
api alice POST "/api/v1/onboard/$OBD/confirm" > "$TMP/obd2.json"
python3 -c "import json; o=json.load(open('$TMP/obd2.json')); os=o['os']; assert os['family']=='debian' and os['package_manager']=='apt' and os['version']=='13', os; assert o['uses_sudo'] is False" && ok "client2 detected as Debian 13 / apt, root" || fail "client2 detection: $(cat "$TMP/obd2.json" | cut -c1-300)"
jq_ 'd["state"]' < "$TMP/obd2.json" | grep -q '^ready$' && ok "client2 preflight passed (not joined; already a lab client)" || fail "client2 state $(jq_ 'd["state"]' < "$TMP/obd2.json"): $(jq_ 'd["error"]' < "$TMP/obd2.json")"
api alice POST /api/v1/onboard '{"name":"nosuch","address":"10.0.11.3","port":22,"user":"root","auth":"key","groups":["staging"]}' >/dev/null; [[ $CODE == 400 ]] && ok "unreachable host -> 400 (no host key)" || fail "unreachable host -> $CODE"
api alice POST /api/v1/onboard '{"name":"bad host","address":"10.0.11.2","user":"root","auth":"key","groups":["staging"]}' >/dev/null; [[ $CODE == 400 ]] && ok "invalid inventory name rejected" || fail "invalid name -> $CODE"

# ---- 4c. Windows machines: pre-staged account + one-time join script ------------
section "windows machines (pre-staged account, one-time script)"
WIN=SMOKE-$RUN_TAG
api alice GET /api/v1/windows > "$TMP/win0.json"; [[ $CODE == 200 ]] && ok "GET windows ($(jq_ 'len(d["machines"])' < "$TMP/win0.json") machine(s), $(jq_ 'len(d["dcs"])' < "$TMP/win0.json") DC address(es))" || fail "GET windows -> $CODE $(cat "$TMP/out")"
python3 -c "import json; d=json.load(open('$TMP/win0.json')); assert d['domain']=='$DOMAIN' and d['netbios']=='EXAMPLE', d; assert {x['name'] for x in d['dcs']}=={'dc1','dc2'} and all(x['ip'].startswith('10.89.250.') for x in d['dcs']), d['dcs']; assert d['default_ou']=='OU=Windows,OU=Computers'" && ok "windows overview: domain, NetBIOS EXAMPLE, dc1/dc2 with lab IPs, default OU" || fail "windows overview content: $(cut -c1-300 "$TMP/win0.json")"
api alice POST /api/v1/windows '{"name":"bad name"}' >/dev/null; [[ $CODE == 400 ]] && ok "invalid NetBIOS name -> 400" || fail "bad name -> $CODE"
api alice POST /api/v1/windows '{"name":"ABCDEFGHIJKLMNOP"}' >/dev/null; [[ $CODE == 400 ]] && ok "16-char name -> 400" || fail "long name -> $CODE"
api alice POST /api/v1/windows "{\"name\":\"$WIN\",\"ou\":\"OU=Bad;Name\"}" >/dev/null; [[ $CODE == 400 ]] && ok "invalid OU -> 400" || fail "bad OU -> $CODE"
api carol POST /api/v1/windows "{\"name\":\"$WIN\"}" >/dev/null; [[ $CODE == 403 ]] && ok "viewer cannot pre-stage -> 403" || fail "viewer windows -> $CODE"
api alice POST /api/v1/windows "{\"name\":\"$(tr A-Z a-z <<<"$WIN")\",\"description\":\"adctl smoke test\",\"dns_dcs\":[\"dc1\"]}" > "$TMP/win1.json"; [[ $CODE == 201 ]] && ok "pre-staged $WIN (name upper-cased, OU created, dns via dc1)" || fail "windows create -> $CODE $(cat "$TMP/out")"
python3 -c "import json; d=json.load(open('$TMP/win1.json')); m=d['machine']; assert m['name']=='$WIN' and m['status']=='pending' and m['ou']=='OU=Windows,OU=Computers' and m['enabled'], m; p=m['pending']; assert p['script_available'] and len(p['script_token'])==32 and p['dns_dcs']==['dc1'], p; assert d['script_url'].endswith('/api/v1/windows/$WIN/script/'+p['script_token']); assert 'join-$WIN.ps1' in d['one_liner']" && ok "answer: pending, OU, token, script_url, one-liner" || fail "windows create content: $(cut -c1-400 "$TMP/win1.json")"
WTOK=$(jq_ 'd["machine"]["pending"]["script_token"]' < "$TMP/win1.json")
api alice POST /api/v1/windows "{\"name\":\"$WIN\"}" >/dev/null; [[ $CODE == 409 ]] && ok "duplicate computer name -> 409" || fail "duplicate -> $CODE"
podman exec dc1 samba-tool computer show "$WIN" > "$TMP/winshow" 2>&1 && grep -q "^dn: CN=$WIN,OU=Windows,OU=Computers," "$TMP/winshow" && ok "AD: computer $WIN\$ exists in OU=Windows,OU=Computers" || fail "AD computer: $(head -3 "$TMP/winshow")"
podman exec dc1 ldbsearch -H /var/lib/samba/private/sam.ldb -b "OU=Windows,OU=Computers,DC=ad,DC=example,DC=com" -s base nTSecurityDescriptor --controls=sd_flags:1:4 2>/dev/null | grep -q nTSecurityDescriptor && ok "OU=Windows,OU=Computers exists (delegation applied only if svc-win-join exists)" || fail "OU missing"
api carol GET "/api/v1/windows/$WIN/script/$WTOK" >/dev/null; [[ $CODE == 403 ]] && ok "viewer cannot download the script -> 403" || fail "viewer script -> $CODE"
api alice GET "/api/v1/windows/$WIN/script/00000000000000000000000000000000" >/dev/null; [[ $CODE == 404 ]] && ok "wrong token -> 404 (and audited as denied)" || fail "wrong token -> $CODE"
curl -sk -b "$TMP/cj-alice" -D "$TMP/hdr" -o "$TMP/join.ps1" "$BASE/api/v1/windows/$WIN/script/$WTOK"
grep -qi "content-disposition: attachment; filename=\"join-$WIN.ps1\"" "$TMP/hdr" && ok "script download served as attachment join-$WIN.ps1" || fail "script headers: $(grep -i content- "$TMP/hdr" | tr '\n' ' ')"
WPW=$(sed -n "s/^\$MachinePassword = '\(.*\)'$/\1/p" "$TMP/join.ps1")
[[ ${#WPW} == 40 ]] && ok "script embeds a 40-char one-time machine password" || fail "password line: ${#WPW} chars"
grep -q "^\$Domain = '$DOMAIN'$" "$TMP/join.ps1" && grep -q "^\$ComputerName = '$WIN'$" "$TMP/join.ps1" && grep -q "Ip = '10.89.250.10'" "$TMP/join.ps1" && grep -q "^\$DnsServers = @('10.89.250.10')$" "$TMP/join.ps1" && grep -q "0x1 -bor 0x40 -bor 0x80" "$TMP/join.ps1" && ok "script: domain, name, dc1 only as DNS, unsecure-join flags" || fail "script content"
printf '%s\n' "$WPW" | podman exec -i -e KRB5CCNAME=MEMORY:winsmoke dc1 kinit "$WIN\$@$REALM" >/dev/null 2>&1 && ok "the one-time password authenticates the computer account (kinit $WIN\$)" || fail "kinit as $WIN\$ with the script password failed"
api alice GET "/api/v1/windows/$WIN/script/$WTOK" >/dev/null; [[ $CODE == 404 ]] && ok "second download of the same script -> 404 (one-time)" || fail "second download -> $CODE"
api alice GET "/api/v1/windows/$WIN" | python3 -c "import json,sys; m=json.load(sys.stdin); assert m['status']=='pending' and m['pending']['downloads']==1 and not m['pending']['script_available'], m" && ok "machine shows pending, 1 download, script no longer available" || fail "machine state after download"
grep -rqF -- "$WPW" "$ADMIN_STATE/audit.jsonl" "$ADMIN_STATE"/jobs/*.log "$ADMIN_STATE/windows.json" 2>/dev/null && fail "ONE-TIME MACHINE PASSWORD LEAKED to audit/jobs/windows.json" || ok "one-time password absent from audit log, job logs and windows.json"
journalctl -u adctl --since '-30m' --no-pager 2>/dev/null | grep -qF -- "$WPW" && fail "ONE-TIME MACHINE PASSWORD in the journal" || ok "one-time password absent from the journal"
api alice POST "/api/v1/windows/$WIN/regenerate" > "$TMP/win2.json"; [[ $CODE == 200 ]] && ok "regenerate: new one-time password + token" || fail "regenerate -> $CODE $(cat "$TMP/out")"
WTOK2=$(jq_ 'd["machine"]["pending"]["script_token"]' < "$TMP/win2.json"); [[ -n $WTOK2 && $WTOK2 != "$WTOK" ]] && ok "new token differs" || fail "token unchanged"
printf '%s\n' "$WPW" | podman exec -i -e KRB5CCNAME=MEMORY:winsmoke dc1 kinit "$WIN\$@$REALM" >/dev/null 2>&1 && fail "old one-time password still valid after regenerate" || ok "old one-time password invalid after regenerate"
curl -sk -b "$TMP/cj-alice" "$BASE/servers/windows/$WIN?token=$WTOK2" > "$TMP/winpage.html"
grep -q "/servers/windows/$WIN/script/$WTOK2" "$TMP/winpage.html" && grep -q 'badge-warn">pending join' "$TMP/winpage.html" && ok "HTML detail page: pending badge + one-time download link" || fail "HTML detail page"
curl -sk -b "$TMP/cj-alice" "$BASE/servers" | grep -q ">$WIN<" && ok "Servers page lists $WIN in the Windows table" || fail "servers page lacks $WIN"
api alice DELETE "/api/v1/windows/$WIN" >/dev/null; [[ $CODE == 200 ]] && ok "remove from domain (computer account deleted)" || fail "windows remove -> $CODE $(cat "$TMP/out")"
podman exec dc1 samba-tool computer show "$WIN" >/dev/null 2>&1 && fail "AD still has $WIN\$" || ok "AD: computer account gone"
api alice GET "/api/v1/windows/$WIN" >/dev/null; [[ $CODE == 404 ]] && ok "removed machine -> 404" || fail "after remove -> $CODE"
api alice GET '/api/v1/audit?limit=200' | python3 -c "import json,sys; a={e['action'] for e in json.load(sys.stdin)}; need={'windows.create','windows.script_download','windows.regenerate','windows.remove'}; assert need<=a, need-a" && ok "audit has windows.create/script_download/regenerate/remove" || fail "windows audit entries"

# ---- 5. DCs and backup --------------------------------------------------------
section "DCs"
api alice GET /api/v1/dcs > "$TMP/dcs.json"; [[ $CODE == 200 ]] && ok "GET dcs" || fail "GET dcs -> $CODE"
python3 -c "import json; d=json.load(open('$TMP/dcs.json')); assert all(x['healthy'] and x['replication_ok'] for x in d['dcs']), d['dcs']; assert len(d['fsmo'])==7" && ok "dc1/dc2 healthy, replication ALL GOOD, 7 FSMO roles" || fail "dc status"
api alice GET /api/v1/dcs/audit | jq_ 'd["ok"]' | grep -q True && ok "adposix audit: no problems" || fail "adposix audit reports problems"

# ---- 5b. backup settings: key generation (one-time download), own key, settings --
section "backup settings"
"$HERE/backup-script-test.sh" > "$TMP/bst.log" 2>&1 && ok "dc-backup.sh unit test: $(tail -1 "$TMP/bst.log")" || { fail "dc-backup.sh unit test"; tail -20 "$TMP/bst.log"; }
BENV=${ADCTL_BACKUP_ENV:-$ADMIN_STATE/backup.env}
cp "$BENV" "$TMP/backup.env.orig" 2>/dev/null || : > "$TMP/backup.env.orig"
api alice GET /api/v1/backups > "$TMP/bk0.json"; [[ $CODE == 200 ]] && ok "GET backups settings" || fail "GET backups -> $CODE"
python3 -c "import json; d=json.load(open('$TMP/bk0.json')); assert d['env_file']=='$BENV', d['env_file']; assert d['supported'] and d['ssh_public_key'].startswith('ssh-ed25519'); assert d['timer']['installed'] is False" && ok "settings: env file $BENV, adctl SSH key shown, no timer unit on the lab host" || fail "backup settings content: $(cut -c1-300 "$TMP/bk0.json")"
api alice POST /api/v1/backups/key/generate '{"passphrase":"short","passphrase_confirm":"short"}' >/dev/null; [[ $CODE == 400 ]] && ok "short passphrase -> 400" || fail "short passphrase -> $CODE"
api alice POST /api/v1/backups/key/generate '{"passphrase":"correct horse battery","passphrase_confirm":"different horse battery"}' >/dev/null; [[ $CODE == 400 ]] && ok "mismatching passphrases -> 400" || fail "mismatch -> $CODE"
python3 -c 'import secrets,string; a=string.ascii_letters+string.digits; print("Smoke-pass-"+"".join(secrets.choice(a) for _ in range(20)))' > "$TMP/bk_pass"; chmod 600 "$TMP/bk_pass"
python3 -c 'import json,sys; p=open(sys.argv[1]).read().strip(); print(json.dumps({"passphrase":p,"passphrase_confirm":p}))' "$TMP/bk_pass" > "$TMP/gen.json"
api carol POST /api/v1/backups/key/generate "$(cat "$TMP/gen.json")" >/dev/null; [[ $CODE == 403 ]] && ok "viewer cannot generate a key -> 403" || fail "viewer gen -> $CODE"
api alice POST /api/v1/backups/key/generate "$(cat "$TMP/gen.json")" > "$TMP/gen_out.json"; [[ $CODE == 201 ]] && ok "generated backup key pair" || fail "generate -> $CODE $(cat "$TMP/out")"
GFPR=$(jq_ 'd["fingerprint"]' < "$TMP/gen_out.json"); GTOK=$(jq_ 'd["download_token"]' < "$TMP/gen_out.json")
[[ ${#GFPR} == 40 && ${#GTOK} == 32 ]] && ok "fingerprint $GFPR, download token issued" || fail "gen answer: $(cat "$TMP/gen_out.json")"
grep -q "^GPG_RECIPIENT=$GFPR$" "$BENV" && ok "backup.env GPG_RECIPIENT set to the new key" || fail "backup.env: $(grep GPG_RECIPIENT "$BENV")"
GHOME=$(jq_ 'd["gnupg_home"]' < "$TMP/bk0.json")
gpg --homedir "$GHOME" --batch --list-keys "$GFPR" >/dev/null 2>&1 && ok "public key imported into $GHOME" || fail "public key not in keyring"
gpg --homedir "$GHOME" --batch --list-secret-keys "$GFPR" >/dev/null 2>&1 && fail "PRIVATE KEY PRESENT in the host keyring" || ok "no private key in the host keyring"
ls /dev/shm/adctl-gpg-* >/dev/null 2>&1 && fail "temporary gpg home left on tmpfs" || ok "temporary gpg home removed"
api carol GET "/api/v1/backups/key/$GTOK" >/dev/null; [[ $CODE == 403 ]] && ok "viewer cannot download the private key -> 403" || fail "viewer key download -> $CODE"
curl -sk -b "$TMP/cj-alice" -D "$TMP/khdr" -o "$TMP/priv.asc" "$BASE/api/v1/backups/key/$GTOK"
grep -q "BEGIN PGP PRIVATE KEY BLOCK" "$TMP/priv.asc" && grep -qi 'content-disposition: attachment; filename="adctl-backup-key-' "$TMP/khdr" && ok "private key downloaded once (armored attachment)" || fail "private key download: $(head -c 80 "$TMP/priv.asc")"
api alice GET "/api/v1/backups/key/$GTOK" >/dev/null; [[ $CODE == 404 ]] && ok "second private-key download -> 404 (one-time)" || fail "second key download -> $CODE"
KH=$(mktemp -d); chmod 700 "$KH"
gpg --homedir "$KH" --batch --quiet --pinentry-mode loopback --passphrase-fd 0 --import "$TMP/priv.asc" < "$TMP/bk_pass" 2>/dev/null && ok "downloaded private key imports with the passphrase" || fail "private key import with passphrase"
echo payload | gpg --homedir "$GHOME" --batch --trust-model always --encrypt -r "$GFPR" -o "$TMP/payload.gpg" 2>/dev/null
gpg --homedir "$KH" --batch --quiet --pinentry-mode loopback --passphrase-fd 0 --decrypt "$TMP/payload.gpg" 2>/dev/null < "$TMP/bk_pass" | grep -q payload && ok "round trip: encrypt with host public key, decrypt with downloaded private key + passphrase" || fail "gpg round trip"
gpgconf --homedir "$KH" --kill gpg-agent 2>/dev/null; rm -rf "$KH"
grep -rqF -- "$(cat "$TMP/bk_pass")" "$ADMIN_STATE/audit.jsonl" "$ADMIN_STATE"/jobs/*.log "$BENV" 2>/dev/null && fail "BACKUP PASSPHRASE LEAKED" || ok "passphrase absent from audit, job logs and backup.env"
journalctl -u adctl --since '-30m' --no-pager 2>/dev/null | grep -qF -- "$(cat "$TMP/bk_pass")" && fail "BACKUP PASSPHRASE in the journal" || ok "passphrase absent from the journal"
api alice GET /api/v1/backups | python3 -c "import json,sys; d=json.load(sys.stdin); assert d['configured'] and d['recipient']=='$GFPR' and 'adctl backup' in d['recipient_uid'], d" && ok "settings now configured with the generated key" || fail "configured flag"
api alice POST /api/v1/backups/key/import '{"public_key":"not a key"}' >/dev/null; [[ $CODE == 400 ]] && ok "garbage public key -> 400" || fail "garbage key -> $CODE"
python3 -c 'import json,sys; print(json.dumps({"public_key": open(sys.argv[1]).read()}))' "$TMP/priv.asc" > "$TMP/imp_priv.json"
api alice POST /api/v1/backups/key/import "$(cat "$TMP/imp_priv.json")" >/dev/null; [[ $CODE == 400 ]] && grep -q PRIVATE "$TMP/out" && ok "pasting a PRIVATE key is refused" || fail "private key import -> $CODE"
# the lab's own backup key becomes the recipient so the existing lab bundles verify
gpg --homedir "$STATE/gnupg" --armor --export lab-backup@ad.example.com > "$TMP/lab.pub"
python3 -c 'import json,sys; print(json.dumps({"public_key": open(sys.argv[1]).read()}))' "$TMP/lab.pub" > "$TMP/imp.json"
api alice POST /api/v1/backups/key/import "$(cat "$TMP/imp.json")" > "$TMP/imp_out.json"; [[ $CODE == 200 ]] && ok "own public key (lab key) imported: $(jq_ 'd["fingerprint"]' < "$TMP/imp_out.json")" || fail "import -> $CODE $(cat "$TMP/out")"
LFPR=$(gpg --homedir "$STATE/gnupg" --list-keys --with-colons lab-backup@ad.example.com | awk -F: '/^fpr/{print $10; exit}')
[[ $(jq_ 'd["fingerprint"]' < "$TMP/imp_out.json") == "$LFPR" ]] && grep -q "^GPG_RECIPIENT=$LFPR$" "$BENV" && ok "recipient switched to the imported key" || fail "recipient after import"
api alice PUT /api/v1/backups/settings '{"offhost_target":"nohost","keep_local":5,"schedule_time":"02:17","schedule_enabled":false}' >/dev/null; [[ $CODE == 400 ]] && ok "invalid off-host target -> 400" || fail "bad target -> $CODE"
api alice PUT /api/v1/backups/settings '{"offhost_target":"","keep_local":0,"schedule_time":"02:17","schedule_enabled":false}' >/dev/null; [[ $CODE == 400 ]] && ok "keep_local 0 -> 400" || fail "keep 0 -> $CODE"
api alice PUT /api/v1/backups/settings '{"offhost_target":"","keep_local":5,"schedule_time":"25:00","schedule_enabled":false}' >/dev/null; [[ $CODE == 400 ]] && ok "bad time -> 400" || fail "bad time -> $CODE"
api alice PUT /api/v1/backups/settings '{"offhost_target":"","keep_local":5,"schedule_time":"03:30","schedule_enabled":true}' > "$TMP/set.json"; [[ $CODE == 200 ]] && ok "settings saved: local only, keep 5, schedule requested" || fail "settings -> $CODE $(cat "$TMP/out")"
python3 -c "import json; d=json.load(open('$TMP/set.json')); assert d['keep_local']==5 and d['offhost_target']=='' and any('not copied off-host' in w for w in d['warnings']), d" && ok "persistent warning: Backups are not copied off-host" || fail "warnings: $(jq_ 'd["warnings"]' < "$TMP/set.json")"
grep -q '^KEEP_LOCAL=5$' "$BENV" && grep -q '^OFFHOST_TARGET=$' "$BENV" && ok "backup.env: KEEP_LOCAL=5, OFFHOST_TARGET empty" || fail "backup.env content: $(cat "$BENV")"
api alice POST /api/v1/backups/test-connection '{"offhost_target":"backup@127.0.0.1:/nonexistent/adctl"}' > "$TMP/tc.json"; [[ $CODE == 200 ]] && jq_ 'd["ok"]' < "$TMP/tc.json" | grep -q False && ok "test connection to an unauthorized target reports failure cleanly" || fail "test connection -> $CODE $(cut -c1-200 "$TMP/tc.json")"
sed -i '/^\(\[\)\?127\.0\.0\.1\b/d' "$ADMIN_STATE/ssh/known_hosts" 2>/dev/null || true
curl -sk -b "$TMP/cj-alice" "$BASE/dcs/backups" > "$TMP/bk.html"
grep -q 'badge-ok">configured' "$TMP/bk.html" && grep -q 'not copied off-host' "$TMP/bk.html" && grep -q 'Run backup now' "$TMP/bk.html" && ok "HTML Backups page: configured, off-host warning badge, Run backup" || fail "backups page content"
curl -sk -b "$TMP/cj-carol" "$BASE/dcs/backups" | grep -q 'viewers cannot change backup settings' && ok "viewer sees the Backups page read-only" || fail "viewer backups page"
latest_before=$(ls -1t /var/lib/adlab/offhost/*.tar.gpg 2>/dev/null | head -1)
JID=$(start_job alice /api/v1/dcs/backup); st=$(wait_job alice "$JID"); [[ $st == succeeded ]] && ok "backup job succeeded ($JID)" || { fail "backup $st"; job_tail "$JID"; }
latest_after=$(ls -1t /var/lib/adlab/offhost/*.tar.gpg 2>/dev/null | head -1)
[[ -n $latest_after && $latest_after != "$latest_before" && -s $latest_after.sha256 ]] && ok "new bundle $(basename "$latest_after") with checksum" || fail "no new backup bundle"
api alice GET /api/v1/dcs | jq_ 'd["latest_backup"]["age_seconds"]' | awk '{exit !($1 < 300)}' && ok "API reports latest backup age < 5 min" || fail "latest backup age"
api alice GET /api/v1/backups | python3 -c "import json,sys; d=json.load(sys.stdin); r=d['last_run']; assert r and r['status']=='ok' and r['bundle']==d['latest_backup']['file'] and r['offhost'].startswith('copied to'), r" && ok "last-run.json: ok, matches the newest bundle, copied to the lab off-host dir" || fail "last run status"
JID=$(start_job alice /api/v1/backups/verify); st=$(wait_job alice "$JID"); [[ $st == succeeded ]] && ok "verify job: checksum ok + encrypted to the configured key ($JID)" || { fail "verify $st"; job_tail "$JID"; }
api alice GET "/api/v1/jobs/$JID" | python3 -c "import json,sys; o='\n'.join(json.load(sys.stdin)['output']); assert 'OK: bundle is intact' in o, o" && ok "verify output confirms recipient key id" || fail "verify output"
# the "not configured" state blocks the backup job with a pointer (then restore the lab recipient)
sed -i 's/^GPG_RECIPIENT=.*/GPG_RECIPIENT=/' "$BENV"
api alice POST /api/v1/dcs/backup >/dev/null; [[ $CODE == 400 ]] && grep -q 'Set up backups' "$TMP/out" && ok "unconfigured: backup job refused with a pointer to the settings page (400)" || fail "unconfigured backup -> $CODE $(cat "$TMP/out")"
curl -sk -b "$TMP/cj-alice" "$BASE/dcs" | grep -q 'Set up backups' && ok "DCs page shows 'Set up backups' instead of Run backup" || fail "dcs page CTA"
curl -sk -b "$TMP/cj-alice" "$BASE/" | grep -q 'not set up' && ok "dashboard tile says backups are not set up" || fail "dashboard tile"
sed -i "s/^GPG_RECIPIENT=.*/GPG_RECIPIENT=$LFPR/" "$BENV"

# ---- 6. audit hygiene ---------------------------------------------------------
section "audit"
api alice GET '/api/v1/audit?limit=1000' > "$TMP/audit.json"
python3 -c "import json; a=json.load(open('$TMP/audit.json')); acts={e['action'] for e in a}; need={'login','user.create','user.set_password','group.create','group.member_add','policy.replace','job.policy_apply','host.add','job.dc_backup','job.backup_verify','backup.key_generate','backup.key_download','backup.key_import','backup.settings','backup.test_connection','windows.create','windows.script_download'}; assert need <= acts, need-acts; assert any(e['action']=='login' and e['result']=='denied' for e in a)" && ok "audit log has entries for every action incl. denied logins" || fail "audit log incomplete"
leak=0
for f in "$TMP/smoke_pw" "$TMP/smoke_pw2" "$TMP/bk_pass" "$STATE"/user_*; do
  if grep -qF -- "$(tr -d '\r\n' < "$f")" "$ADMIN_STATE/audit.jsonl" "$ADMIN_STATE"/jobs/*.log 2>/dev/null; then leak=1; fi
  if journalctl -u adctl --since '-2h' --no-pager 2>/dev/null | grep -qF -- "$(tr -d '\r\n' < "$f")"; then leak=1; fi
done
[[ $leak == 0 ]] && ok "no password appears in audit log, job logs or journal" || fail "PASSWORD LEAK in logs"
api alice POST /api/v1/logout >/dev/null; [[ $CODE == 200 ]] && ok "logout" || fail "logout -> $CODE"
api alice GET /api/v1/me >/dev/null; [[ $CODE == 401 ]] && ok "session invalid after logout" || fail "session still valid"

# ---- cleanup -------------------------------------------------------------------
if [[ ${KEEP:-0} != 1 ]]; then
  section "cleanup"
  login_api alice "$STATE/user_alice" >/dev/null
  if grep -q 'client4' "$ROOT/ansible/inventories/lab/hosts.yml"; then
    api alice DELETE "/api/v1/hosts/client4?group=staging" >/dev/null && [[ $CODE == 200 ]] && ok "client4 removed from inventory" || fail "remove client4 -> $CODE"
  else ok "client4 not in inventory"; fi
  if git -C "$ROOT" diff --quiet HEAD -- ansible/inventories/lab/hosts.yml; then ok "inventory already clean in git"; else
    git -C "$ROOT" -c user.name=adctl -c user.email=adctl@localhost commit -q -m "inventory: client4 removed (adctl smoke test cleanup)" -- ansible/inventories/lab/hosts.yml && ok "inventory cleanup committed" || fail "inventory cleanup commit"; fi
  podman rm -f client4 >/dev/null 2>&1 && ok "client4 container removed" || fail "client4 rm"
  podman exec client2 sh -c 'grep -v adctl@ /root/.ssh/authorized_keys > /root/.ssh/ak.tmp; mv /root/.ssh/ak.tmp /root/.ssh/authorized_keys' >/dev/null 2>&1 || true
  podman exec dc1 samba-tool computer delete client4 >/dev/null 2>&1 && ok "AD computer account CLIENT4 deleted" || ok "no AD computer account CLIENT4 to delete"
  podman exec dc1 samba-tool dns delete localhost $DOMAIN client4 A $CLIENT4_IP -P >/dev/null 2>&1 || true
  podman exec dc1 samba-tool computer delete "$WIN" >/dev/null 2>&1 || true
  podman exec dc1 samba-tool user delete "$SMOKE_USER" >/dev/null 2>&1 && ok "smoke user deleted" || fail "user delete"
  podman exec dc1 samba-tool group delete "$SMOKE_GROUP" >/dev/null 2>&1 && ok "smoke group deleted" || fail "group delete"
  api alice POST /api/v1/logout >/dev/null
fi

printf '\n== result: %d passed, %d failed\n' "$PASS" "$FAIL"
[[ $FAIL == 0 ]]
