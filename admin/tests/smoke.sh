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
PROD_NAME=ProdApps$RUN_TAG
SRV_NAME=Servers$RUN_TAG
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
for p in users groups teams teams/new organization 'organization?ou=@root' 'organization?ou=CN%3DUsers' policy permissions servers servers/onboard servers/windows/new dcs dcs/backups jobs audit help help/windows help/backups help/organization help/teams help/distribution-lists help/gpo-links; do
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
# a client's sssd carries LOGIN GROUP: simple_allow_groups (simple provider) or the
# login_groups header of the ad_access_filter snippet (ad provider)
client_has_login_group() { # client group
  podman exec "$1" sh -c "grep -E '^simple_allow_groups' /etc/sssd/sssd.conf 2>/dev/null; sed -n 's/^# login_groups: //p' /etc/sssd/conf.d/50-ad-access-filter.conf 2>/dev/null" | tr ', ' '\n\n' | grep -qx "$2"
}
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
client_has_login_group client3 "$SMOKE_GROUP" && ok "client3 sssd carries the new login group $SMOKE_GROUP ($(podman exec client3 grep -E '^access_provider' /etc/sssd/sssd.conf | tr -d ' '))" || fail "client3 sssd not updated"
client_has_login_group client1 "$SMOKE_GROUP" && fail "client1 (production) wrongly got the staging group" || ok "client1 (production) unchanged"
sleep 3
[[ $(ssh_check "$SMOKE_USER" client3) == allowed ]] && ok "after: $SMOKE_USER can ssh to client3 (new login group works)" || fail "after: $SMOKE_USER still cannot ssh to client3"
# revert
api alice PUT /api/v1/policy "$(cat "$TMP/policy_orig.json")" >/dev/null; [[ $CODE == 200 ]] && ok "policy reverted in YAML" || fail "revert PUT -> $CODE"
JID=$(start_job alice /api/v1/policy/apply); st=$(wait_job alice "$JID"); [[ $st == succeeded ]] && ok "revert apply succeeded" || { fail "revert apply $st"; job_tail "$JID" 20; }
client_has_login_group client3 "$SMOKE_GROUP" && fail "client3 still has $SMOKE_GROUP" || ok "client3 sssd reverted"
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
# "Can I create an OU for Linux servers? Example: ProdApps": the OU is created from the
# Add form (new OU inside OU=Linux,OU=Computers), delegated to svc-linux-join, written
# to the inventory as ad_computer_ou, and the join lands there.
PRODOU="OU=$PROD_NAME,OU=Linux,OU=Computers"
api alice POST /api/v1/hosts "{\"name\":\"client4\",\"group\":\"staging\",\"join\":true,\"ou\":\"OU=Linux,OU=Computers\",\"new_ou\":\"$PROD_NAME\"}" > "$TMP/add.json"; [[ $CODE == 202 ]] && ok "client4 added to staging with a new computer OU $PROD_NAME, join job started" || fail "add host -> $CODE $(cat "$TMP/out")"
grep -q 'client4' "$ROOT/ansible/inventories/lab/hosts.yml" && ok "hosts.yml contains client4" || fail "hosts.yml not updated"
grep -A2 'client4:' "$ROOT/ansible/inventories/lab/hosts.yml" | grep -q "ad_computer_ou: $PRODOU" && ok "hosts.yml: client4 has ad_computer_ou: $PRODOU (written by adctl)" || fail "ad_computer_ou host var missing: $(grep -A2 'client4:' "$ROOT/ansible/inventories/lab/hosts.yml")"
api alice GET /api/v1/ous | python3 -c "import json,sys; d=json.load(sys.stdin); o=[x for x in d['ous'] if x['rel']=='$PRODOU'][0]; assert 'svc-linux-join' in o['join_delegations'], o" && ok "new OU $PROD_NAME has the svc-linux-join delegation" || fail "delegation on $PRODOU"
JID=$(jq_ 'd["job"]["id"]' < "$TMP/add.json"); st=$(wait_job alice "$JID"); [[ $st == succeeded ]] && ok "join/configure job succeeded ($JID)" || { fail "join job $st"; job_tail "$JID" 25; }
podman exec client4 adcli testjoin --domain=$DOMAIN >/dev/null 2>&1 && ok "client4: adcli testjoin OK" || fail "client4: adcli testjoin failed"
podman exec dc1 samba-tool computer show client4 2>/dev/null | grep -qi "^dn: CN=client4,$PRODOU," && ok "AD: computer account CLIENT4 was created in $PRODOU" || fail "client4 computer DN: $(podman exec dc1 samba-tool computer show client4 2>&1 | head -1)"
api alice GET /api/v1/hosts | python3 -c "import json,sys; h=[x for x in json.load(sys.stdin) if x['name']=='client4'][0]; assert h['vars']['ad_computer_ou']=='$PRODOU', h['vars']" && ok "Servers API shows client4's computer OU" || fail "hosts API computer OU"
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
# second placement: OU=<ProdApps>,OU=<Servers> outside the Linux OU; OU=Servers exists without
# any delegation, the ProdApps OU is typed into the onboarding form and must get it automatically
api alice POST /api/v1/ous "{\"name\":\"$SRV_NAME\"}" >/dev/null; [[ $CODE == 201 ]] && ok "OU=$SRV_NAME created at the domain root (no delegation)" || fail "create OU=$SRV_NAME -> $CODE $(cat "$TMP/out")"
PRODOU2="OU=$PROD_NAME,OU=$SRV_NAME"
python3 -c 'import json,sys; print(json.dumps({"name":"client4","address":sys.argv[1],"port":22,"user":"onboard","auth":"password","password":open(sys.argv[2]).read().strip(),"groups":["staging"],"ou":"OU="+sys.argv[3],"new_ou":sys.argv[4]}))' "$SSH_IP" "$TMP/onboard_pw" "$SRV_NAME" "$PROD_NAME" > "$TMP/ob.json"
api alice POST /api/v1/onboard "$(cat "$TMP/ob.json")" > "$TMP/ob1.json"; [[ $CODE == 201 ]] && ok "onboard start: host key scanned" || fail "onboard start -> $CODE $(cat "$TMP/out")"
OBID=$(jq_ 'd["id"]' < "$TMP/ob1.json")
[[ $(jq_ 'd["ou"]' < "$TMP/ob1.json") == "$PRODOU2" ]] && ok "onboarding carries the computer OU $PRODOU2" || fail "onboarding ou: $(jq_ 'd["ou"]' < "$TMP/ob1.json")"
api alice GET /api/v1/ous | python3 -c "import json,sys; d=json.load(sys.stdin); o={x['rel']:x for x in d['ous']}; assert 'svc-linux-join' in o['$PRODOU2']['join_delegations']; assert o['OU=$SRV_NAME']['join_delegations']==[]" && ok "$PRODOU2 created with the svc-linux-join delegation (its parent has none)" || fail "delegation on $PRODOU2"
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
podman exec dc1 samba-tool computer show client4 2>/dev/null | grep -qi "^dn: CN=client4,$PRODOU2," && ok "AD: SSH-onboarded client4 joined into $PRODOU2" || fail "client4 computer DN: $(podman exec dc1 samba-tool computer show client4 2>&1 | head -1)"
grep -A8 'client4:' "$ROOT/ansible/inventories/lab/hosts.yml" | grep -q "ad_computer_ou: $PRODOU2" && ok "hosts.yml: ad_computer_ou: $PRODOU2 for the onboarded host" || fail "ad_computer_ou after onboarding"
# an already-joined server moved to another OU keeps working (lookups are by name, not DN)
api alice POST /api/v1/move "{\"kind\":\"computer\",\"names\":[\"client4\"],\"target\":\"$PRODOU\"}" >/dev/null; [[ $CODE == 200 ]] && ok "computer account client4 moved to $PRODOU" || fail "move client4 -> $CODE $(cat "$TMP/out")"
podman exec dc1 samba-tool computer show client4 2>/dev/null | grep -qi "^dn: CN=client4,$PRODOU," && ok "AD: client4 now in $PRODOU" || fail "client4 DN after move"
podman exec client4 sss_cache -E >/dev/null 2>&1; podman exec client4 adcli testjoin --domain=$DOMAIN >/dev/null 2>&1 && ok "client4: adcli testjoin still OK after its computer account moved" || fail "client4 testjoin after move"
for _ in 1 2 3 4 5 6; do podman exec client4 id dave >/dev/null 2>&1 && break; sleep 5; done
podman exec client4 id dave >/dev/null 2>&1 && ok "client4 still resolves AD users after the move" || fail "client4 id dave after move"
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
curl -sk -b "$TMP/cj-alice" -o "$TMP/page" "$BASE/servers"; grep -q ">$WIN<" "$TMP/page" && ok "Servers page lists $WIN in the Windows table" || fail "servers page lacks $WIN"
api alice DELETE "/api/v1/windows/$WIN" >/dev/null; [[ $CODE == 200 ]] && ok "remove from domain (computer account deleted)" || fail "windows remove -> $CODE $(cat "$TMP/out")"
podman exec dc1 samba-tool computer show "$WIN" >/dev/null 2>&1 && fail "AD still has $WIN\$" || ok "AD: computer account gone"
api alice GET "/api/v1/windows/$WIN" >/dev/null; [[ $CODE == 404 ]] && ok "removed machine -> 404" || fail "after remove -> $CODE"
api alice GET '/api/v1/audit?limit=200' | python3 -c "import json,sys; a={e['action'] for e in json.load(sys.stdin)}; need={'windows.create','windows.script_download','windows.regenerate','windows.remove'}; assert need<=a, need-a" && ok "audit has windows.create/script_download/regenerate/remove" || fail "windows audit entries"

# ---- 4d. organization: OUs, object moves, distribution lists, teams, GPO links ---
section "organization, distribution lists, teams, GPO links"
T=$RUN_TAG
OU_A="Smoke Org $T"; OU_A_REL="OU=$OU_A"; OU_B_REL="OU=Staff,$OU_A_REL"
q() { python3 -c 'import urllib.parse,sys; print(urllib.parse.quote(sys.argv[1], safe=""))' "$1"; }
api alice GET /api/v1/ous > "$TMP/org0.json"; [[ $CODE == 200 ]] && ok "GET ous" || fail "GET ous -> $CODE"
python3 -c "import json; d=json.load(open('$TMP/org0.json')); o={x['rel']:x for x in d['ous']}; assert o['CN=Users']['system'] and o['CN=Users']['usable'] and o['CN=Users']['counts']['users']>=5; assert o['CN=Builtin']['system'] and not o['CN=Builtin']['usable']; assert o['OU=Domain Controllers']['system'] and o['OU=Domain Controllers']['counts']['computers']==2; assert 'svc-linux-join' in o['OU=Linux,OU=Computers']['join_delegations']; assert d['defaults']['users']=='CN=Users' and d['defaults']['linux']=='OU=Linux,OU=Computers' and d['defaults']['teams']=='OU=Teams'; assert len(d['gpos'])>=2 and d['domain_links'][0]['name']=='Default Domain Policy'" && ok "tree: system containers flagged, counts, join delegation on the Linux OU, defaults, GPOs, domain link" || fail "organization content"
api alice POST /api/v1/ous "{\"name\":\"$OU_A\",\"description\":\"adctl smoke\"}" > "$TMP/ou1.json"; [[ $CODE == 201 && $(jq_ 'd["rel"]' < "$TMP/ou1.json") == "$OU_A_REL" ]] && ok "create $OU_A_REL (name with a space)" || fail "create OU -> $CODE $(cat "$TMP/out")"
api alice POST /api/v1/ous "{\"name\":\"Staff\",\"parent\":\"$OU_A_REL\"}" >/dev/null; [[ $CODE == 201 ]] && ok "create child $OU_B_REL" || fail "create child OU -> $CODE $(cat "$TMP/out")"
api alice POST /api/v1/ous "{\"name\":\"Staff\",\"parent\":\"$OU_A_REL\"}" >/dev/null; [[ $CODE == 409 ]] && ok "duplicate OU -> 409" || fail "duplicate OU -> $CODE"
badnames=0
for bad in 'a,b' 'a=b' 'x+y' '#x' '-x' 'a\b' 'a;b' '<x>' 'a/b' '' '   '; do
  python3 -c 'import json,sys; print(json.dumps({"name": sys.argv[1], "parent": sys.argv[2]}))' "$bad" "$OU_A_REL" > "$TMP/bad.json"
  api alice POST /api/v1/ous "$(cat "$TMP/bad.json")" >/dev/null; [[ $CODE == 400 ]] || { badnames=1; fail "OU name $(printf %q "$bad") -> $CODE (expected 400)"; }
done; [[ $badnames == 0 ]] && ok "OU names with , = + ; \\ < > / or a leading # or - (and empty names) are rejected (400)"
api alice POST /api/v1/ous '{"name":"x","parent":"DC=ad,DC=example,DC=com"}' >/dev/null; [[ $CODE == 400 ]] && ok "parent with DC= components -> 400" || fail "DC parent -> $CODE"
api alice POST /api/v1/ous '{"name":"x","parent":"CN=Users"}' >/dev/null; [[ $CODE == 409 ]] && ok "OU inside a system container -> 409" || fail "OU in CN=Users -> $CODE"
api carol POST /api/v1/ous '{"name":"viewer-try"}' >/dev/null; [[ $CODE == 403 ]] && ok "viewer cannot create an OU -> 403" || fail "viewer OU -> $CODE"
api carol GET /api/v1/ous >/dev/null; [[ $CODE == 200 ]] && ok "viewer can read the tree" || fail "viewer GET ous -> $CODE"
api alice POST "/api/v1/ous/delegate?ou=$(q "$OU_B_REL")" '{"purpose":"linux"}' > "$TMP/del.json"; [[ $CODE == 200 ]] && grep -q "join delegation to svc-linux-join set on $OU_B_REL" "$TMP/del.json" && ok "explicit Linux join delegation on an existing OU" || fail "delegate -> $CODE $(cat "$TMP/out")"
api alice POST "/api/v1/ous/delegate?ou=$(q "$OU_B_REL")" '{"purpose":"linux"}' | jq_ 'd["changed"]' | grep -q False && ok "delegation is idempotent (second call: no change)" || fail "delegate twice"
api alice POST "/api/v1/ous/delegate?ou=$(q "$OU_B_REL")" '{"purpose":"mail"}' >/dev/null; [[ $CODE == 400 ]] && ok "unknown delegation purpose -> 400" || fail "delegate purpose -> $CODE"
api alice POST "/api/v1/ous/delegate?ou=$(q CN=Computers)" '{"purpose":"linux"}' >/dev/null; [[ $CODE == 409 ]] && ok "delegation on a built-in container refused" || fail "delegate CN=Computers -> $CODE"
# system containers and OUs: never renamed, moved or deleted
api alice PATCH "/api/v1/ous?ou=$(q CN=Users)" '{"name":"People"}' >/dev/null; [[ $CODE == 409 ]] && ok "rename CN=Users -> 409 (system container)" || fail "rename CN=Users -> $CODE"
api alice DELETE "/api/v1/ous?ou=$(q CN=Computers)" >/dev/null; [[ $CODE == 409 ]] && ok "delete CN=Computers -> 409" || fail "delete CN=Computers -> $CODE"
api alice DELETE "/api/v1/ous?ou=$(q 'OU=Domain Controllers')" >/dev/null; [[ $CODE == 409 ]] && ok "delete OU=Domain Controllers -> 409 (system OU)" || fail "delete DC OU -> $CODE"
api alice PATCH "/api/v1/ous?ou=$(q 'OU=Domain Controllers')" "{\"parent\":\"$OU_A_REL\"}" >/dev/null; [[ $CODE == 409 ]] && ok "move OU=Domain Controllers -> 409" || fail "move DC OU -> $CODE"
podman exec dc1 samba-tool ou list 2>/dev/null | grep -q '^OU=Domain Controllers$' && ok "AD: Domain Controllers OU untouched" || fail "Domain Controllers OU changed"
# user and groups created in an OU (existing OU, and "new OU inside it")
python3 -c 'import json,sys; print(json.dumps({"name": sys.argv[1], "password": open(sys.argv[2]).read().strip(), "ou": sys.argv[3]}))' "orgu$T" "$TMP/smoke_pw" "$OU_B_REL" > "$TMP/cu2.json"
api alice POST /api/v1/users "$(cat "$TMP/cu2.json")" >/dev/null; [[ $CODE == 201 ]] && ok "create user orgu$T in $OU_B_REL" || fail "create user in OU -> $CODE $(cat "$TMP/out")"
podman exec dc1 samba-tool user show "orgu$T" 2>/dev/null | grep -q "^dn: CN=orgu$T,$OU_B_REL," && ok "AD: user DN is under $OU_B_REL" || fail "user DN: $(podman exec dc1 samba-tool user show "orgu$T" 2>&1 | head -1)"
api alice POST /api/v1/groups "{\"name\":\"linux-org-$T\",\"ou\":\"$OU_A_REL\",\"new_ou\":\"Groups\"}" > "$TMP/cg2.json"; [[ $CODE == 201 ]] && grep -q "OU created: OU=Groups,$OU_A_REL" "$TMP/cg2.json" && ok "create security group in a new OU typed into the picker (OU=Groups created)" || fail "group in new OU -> $CODE $(cat "$TMP/out")"
api alice GET /api/v1/groups | python3 -c "import json,sys; g=[x for x in json.load(sys.stdin) if x['name']=='linux-org-$T'][0]; assert g['kind']=='security' and g['gid']>=200000 and g['ou']=='OU=Groups,$OU_A_REL', g" && ok "group: security, POSIX gid, OU reported" || fail "group in OU content"
api alice GET /api/v1/users | python3 -c "import json,sys; u=[x for x in json.load(sys.stdin) if x['name']=='orgu$T'][0]; assert u['ou']=='$OU_B_REL' and u['uid']>=200000, u" && ok "user: uid allocated, OU reported" || fail "user OU content"
# distribution lists
DL=dl-smoke-$T
api alice POST /api/v1/groups "{\"name\":\"$DL\",\"kind\":\"distribution\"}" >/dev/null; [[ $CODE == 400 ]] && ok "distribution list without mail -> 400" || fail "DL without mail -> $CODE"
api alice POST /api/v1/groups "{\"name\":\"$DL\",\"kind\":\"distribution\",\"mail\":\"not-an-address\"}" >/dev/null; [[ $CODE == 400 ]] && ok "distribution list with an invalid mail -> 400" || fail "DL bad mail -> $CODE"
api alice POST /api/v1/groups "{\"name\":\"linux-nomail-$T\",\"mail\":\"x@$DOMAIN\"}" >/dev/null; [[ $CODE == 400 ]] && ok "mail on a security group -> 400" || fail "mail on security group -> $CODE"
api alice POST /api/v1/groups "{\"name\":\"$DL\",\"kind\":\"distribution\",\"scope\":\"universal\",\"mail\":\"smoke-$T@$DOMAIN\",\"description\":\"smoke list\",\"managed_by\":\"alice\",\"ou\":\"$OU_A_REL\"}" >/dev/null; [[ $CODE == 201 ]] && ok "create distribution list $DL <smoke-$T@$DOMAIN>" || fail "create DL -> $CODE $(cat "$TMP/out")"
api alice POST /api/v1/groups "{\"name\":\"${DL}b\",\"kind\":\"distribution\",\"mail\":\"smoke-$T@$DOMAIN\"}" >/dev/null; [[ $CODE == 409 ]] && ok "duplicate mail address -> 409" || fail "duplicate mail -> $CODE"
api alice POST "/api/v1/groups/$DL/members" "{\"member\":\"orgu$T\"}" >/dev/null; [[ $CODE == 200 ]] && ok "add a member to the list" || fail "DL member -> $CODE $(cat "$TMP/out")"
api alice GET /api/v1/groups | python3 -c "import json,sys; g=[x for x in json.load(sys.stdin) if x['name']=='$DL'][0]; assert g['kind']=='distribution' and g['scope']=='universal' and g['gid']==0 and g['mail']=='smoke-$T@$DOMAIN' and g['managed_by']=='alice' and g['members']==['orgu$T'] and g['ou']=='$OU_A_REL', g" && ok "API: kind distribution, universal, no gid, mail, managed_by, member, OU" || fail "DL content"
podman exec dc1 ldbsearch -H /var/lib/samba/private/sam.ldb "(sAMAccountName=$DL)" groupType gidNumber mail 2>/dev/null > "$TMP/dl.ldif"
grep -q '^groupType: 8$' "$TMP/dl.ldif" && grep -q "^mail: smoke-$T@$DOMAIN" "$TMP/dl.ldif" && ! grep -q '^gidNumber' "$TMP/dl.ldif" && ok "AD: groupType 8 (universal distribution), mail set, no gidNumber" || fail "DL in AD: $(grep -E 'groupType|gidNumber|mail' "$TMP/dl.ldif" | tr '\n' ' ')"
podman exec client1 sss_cache -E >/dev/null 2>&1; podman exec client1 getent group "$DL" >/dev/null 2>&1 && fail "distribution list visible on Linux" || ok "client1: the list is not a Linux group (getent finds nothing)"
curl -sk -b "$TMP/cj-alice" "$BASE/groups" > "$TMP/groups.html"
grep -q 'distribution list</span>' "$TMP/groups.html" && grep -q 'badge-info">security</span>' "$TMP/groups.html" && grep -q 'only when a mail system reads it' "$TMP/groups.html" && ok "HTML Groups: type badges and the mail-system note" || fail "groups page badges/note"
# a list can never be used in the policy
python3 -c 'import json,sys; p=json.load(open(sys.argv[1]))["policy"]; p["access_policy"]["staging"]["login_groups"].append(sys.argv[2]); print(json.dumps(p))' "$TMP/policy0.json" "$DL" > "$TMP/policy_dl.json"
api alice PUT /api/v1/policy "$(cat "$TMP/policy_dl.json")" >/dev/null; [[ $CODE == 400 ]] && grep -q 'distribution list' "$TMP/out" && ok "policy naming a distribution list rejected (400)" || fail "policy with DL -> $CODE $(cut -c1-200 "$TMP/out")"
code=$(curl -sk -b "$TMP/cj-form" -o /dev/null -w '%{http_code} %{redirect_url}' --data-urlencode "csrf=$FORM_CSRF" --data-urlencode "login_groups=linux-login-all $DL" "$BASE/policy/staging/login_groups"); [[ $code == 303*err=*distribution* ]] && ok "policy form naming a distribution list refused" || fail "policy form with DL: $code"
grep -q "$DL" "$ROOT/ansible/inventories/lab/group_vars/all/access_policy.yml" && fail "DL written to access_policy.yml" || ok "access_policy.yml unchanged"
# conversion security <-> distribution
api alice POST /api/v1/groups/linux-login-all/convert "{\"kind\":\"distribution\",\"mail\":\"la-$T@$DOMAIN\"}" >/dev/null; [[ $CODE == 409 ]] && grep -q 'referenced in the access policy' "$TMP/out" && ok "converting a group the policy names -> 409" || fail "convert policy group -> $CODE"
api alice POST /api/v1/groups/linux-identity-admins/convert "{\"kind\":\"distribution\",\"mail\":\"ia-$T@$DOMAIN\"}" >/dev/null; [[ $CODE == 409 ]] && ok "converting an adctl role group -> 409" || fail "convert role group -> $CODE"
api alice POST "/api/v1/groups/linux-org-$T/convert" "{\"kind\":\"distribution\",\"mail\":\"org-$T@$DOMAIN\"}" > "$TMP/conv.json"; [[ $CODE == 200 ]] && grep -q 'gidNumber .* removed' "$TMP/conv.json" && ok "security -> distribution list (gidNumber removed)" || fail "convert to DL -> $CODE $(cat "$TMP/out")"
api alice POST "/api/v1/groups/linux-org-$T/convert" '{"kind":"security"}' > "$TMP/conv2.json"; [[ $CODE == 200 ]] && grep -q 'gidNumber=' "$TMP/conv2.json" && ok "distribution list -> security (new gid allocated)" || fail "convert to security -> $CODE $(cat "$TMP/out")"
api carol POST "/api/v1/groups/linux-org-$T/convert" '{"kind":"distribution","mail":"v@x.io"}' >/dev/null; [[ $CODE == 403 ]] && ok "viewer cannot convert -> 403" || fail "viewer convert -> $CODE"
# moving objects (single, bulk, into a new OU); identity is unchanged
uid_before=$(podman exec dc1 adposix --json show "$SMOKE_USER" | jq_ 'd["object"]["uidNumber"]')
api alice POST /api/v1/move "{\"kind\":\"user\",\"names\":[\"$SMOKE_USER\",\"orgu$T\"],\"target\":\"$OU_A_REL\",\"new_ou\":\"Moved\"}" > "$TMP/mv.json"; [[ $CODE == 200 ]] && ok "bulk move of 2 users into a new OU (OU=Moved)" || fail "bulk move -> $CODE $(cat "$TMP/out")"
MOVED="OU=Moved,$OU_A_REL"
podman exec dc1 samba-tool user show "$SMOKE_USER" 2>/dev/null | grep -q "^dn: CN=.*,$MOVED," && ok "AD: $SMOKE_USER is now under $MOVED" || fail "moved user DN"
podman exec dc1 adposix --json show "$SMOKE_USER" > "$TMP/show2.json"
python3 -c "import json; d=json.load(open('$TMP/show2.json'))['object']; assert d['uidNumber']=='$uid_before'; assert any('CN=$SMOKE_GROUP,' in m for m in d['memberOf'])" && ok "moved user keeps uidNumber and group membership" || fail "identity changed by the move"
podman exec -i -e KRB5CCNAME=MEMORY:smoke dc1 kinit "$SMOKE_USER@$REALM" < "$TMP/smoke_pw" >/dev/null 2>&1 && ok "moved user still authenticates (kinit)" || fail "kinit after move"
for _ in $(seq 1 20); do podman exec dc2 ldbsearch -H /var/lib/samba/private/sam.ldb "(sAMAccountName=$SMOKE_USER)" dn 2>/dev/null | grep -q "$MOVED" && break; sleep 2; done
podman exec client1 sss_cache -E >/dev/null 2>&1; for _ in 1 2 3 4 5 6; do podman exec client1 id "$SMOKE_USER" > "$TMP/id2" 2>&1 && break; sleep 5; done
grep -q "uid=$uid_before(" "$TMP/id2" && grep -q "($SMOKE_GROUP)" "$TMP/id2" && ok "client1: id of the moved user unchanged (uid, groups)" || fail "client1 id after move: $(cat "$TMP/id2")"
api alice POST /api/v1/move "{\"kind\":\"group\",\"names\":[\"$SMOKE_GROUP\"],\"target\":\"$OU_A_REL\"}" >/dev/null; [[ $CODE == 200 ]] && ok "move a group" || fail "move group -> $CODE $(cat "$TMP/out")"
# a LOGIN group moved to another OU changes its DN, which the hosts' ad_access_filter
# names: adctl must re-apply the policy to the affected hosts by itself (docs/linux-clients.md#access-provider)
LG_DN0=$(podman exec dc1 ldbsearch -H /var/lib/samba/private/sam.ldb "(sAMAccountName=linux-login-production)" dn 2>/dev/null | sed -n 's/^dn: //p')
api alice POST /api/v1/move "{\"kind\":\"group\",\"names\":[\"linux-login-production\"],\"target\":\"$OU_A_REL\"}" > "$TMP/lgmv.json"; [[ $CODE == 200 ]] && ok "move the login group linux-login-production to $OU_A_REL" || fail "move login group -> $CODE $(cat "$TMP/out")"
LGJ=$(python3 -c "import json,re; m=[x for x in json.load(open('$TMP/lgmv.json'))['messages'] if 'policy re-apply job' in x]; print(re.search(r'job (\S+) started', m[0]).group(1) if m else '')")
[[ -n $LGJ ]] && ok "answer names the automatic policy re-apply job ($LGJ)" || fail "no re-apply job in the move answer: $(cat "$TMP/lgmv.json")"
grep -q '"client1, client2 (linux-login-production' "$TMP/lgmv.json" || python3 -c "import json; m=' '.join(json.load(open('$TMP/lgmv.json'))['messages']); assert 'client1' in m and 'client2' in m and 'client3' not in m" && ok "re-apply limited to the hosts whose policy lists the group (client1, client2; not client3)" || fail "re-apply hosts: $(cat "$TMP/lgmv.json")"
if [[ -n $LGJ ]]; then st=$(wait_job alice "$LGJ"); [[ $st == succeeded ]] && ok "automatic re-apply job succeeded" || { fail "re-apply job $st"; job_tail "$LGJ" 20; }; fi
podman exec client2 grep -q "CN=linux-login-production,$OU_A_REL," /etc/sssd/conf.d/50-ad-access-filter.conf && ok "client2 ad_access_filter now holds the group's new DN" || fail "client2 filter not updated: $(podman exec client2 grep ad_access_filter /etc/sssd/conf.d/50-ad-access-filter.conf)"
podman exec client3 grep -q "$OU_A_REL" /etc/sssd/conf.d/50-ad-access-filter.conf && fail "client3 (staging) filter mentions the moved group" || ok "client3 (staging, does not list the group) untouched"
api alice GET '/api/v1/audit?limit=50' | python3 -c "import json,sys; a=[e for e in json.load(sys.stdin) if e['action']=='job.policy_apply' and 'login group DN changed' in e.get('detail','')]; assert a" && ok "audit: job.policy_apply with 'login group DN changed'" || fail "audit entry for the automatic re-apply"
podman cp "$ROOT/tests/lab/state/user_alice" client3:/root/pw/alice >/dev/null 2>&1; podman exec client3 chmod 600 /root/pw/alice
podman exec -e PWFILE=/root/pw/alice -e SSH_ASKPASS=/usr/local/bin/askpass-file -e SSH_ASKPASS_REQUIRE=force -e DISPLAY=none client3 sh -c "setsid -w ssh -q -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o PubkeyAuthentication=no -o GSSAPIAuthentication=no -o NumberOfPasswordPrompts=1 -o ConnectTimeout=10 -o PreferredAuthentications=password,keyboard-interactive alice@client2.$DOMAIN 'echo LOGIN-OK' < /root/pw/alice" 2>/dev/null | grep -q LOGIN-OK && ok "alice (linux-login-production) still logs in to client2 after the group moved" || fail "alice login to client2 after the login group moved"
api alice POST /api/v1/move "{\"kind\":\"group\",\"names\":[\"linux-login-production\"],\"target\":\"CN=Users\"}" > "$TMP/lgmv2.json"; [[ $CODE == 200 ]] && ok "login group moved back to CN=Users" || fail "move back -> $CODE $(cat "$TMP/out")"
LGJ2=$(python3 -c "import json,re; m=[x for x in json.load(open('$TMP/lgmv2.json'))['messages'] if 'policy re-apply job' in x]; print(re.search(r'job (\S+) started', m[0]).group(1) if m else '')")
[[ -n $LGJ2 ]] && st=$(wait_job alice "$LGJ2") && [[ $st == succeeded ]] && ok "re-apply after the move back succeeded ($LGJ2)" || fail "re-apply after move back: ${st:-no job}"
podman exec client2 grep -q "ad_access_filter = .*$LG_DN0" /etc/sssd/conf.d/50-ad-access-filter.conf && ok "client2 filter holds the original DN again" || fail "client2 filter after move back"
[[ -z $(git -C "$ROOT" status --porcelain -- ansible/inventories/) ]] && ok "inventory tree clean after the automatic re-applies" || fail "inventory tree dirty: $(git -C "$ROOT" status --porcelain -- ansible/inventories/)"
api alice POST /api/v1/move "{\"kind\":\"user\",\"names\":[\"$SMOKE_USER\"],\"target\":\"CN=Builtin\"}" >/dev/null; [[ $CODE == 400 ]] && ok "move into CN=Builtin refused" || fail "move to Builtin -> $CODE"
api alice POST /api/v1/move "{\"kind\":\"user\",\"names\":[\"$SMOKE_USER\"],\"target\":\"\"}" >/dev/null; [[ $CODE == 400 ]] && ok "move to the domain root refused" || fail "move to root -> $CODE"
api alice POST /api/v1/move '{"kind":"user","names":["krbtgt"],"target":"'"$OU_A_REL"'"}' >/dev/null; [[ $CODE == 409 ]] && ok "built-in account krbtgt cannot be moved (409)" || fail "move krbtgt -> $CODE $(cat "$TMP/out")"
api alice POST /api/v1/move '{"kind":"computer","names":["dc1"],"target":"'"$OU_A_REL"'"}' >/dev/null; [[ $CODE == 409 ]] && ok "a domain controller cannot be moved (409)" || fail "move dc1 -> $CODE $(cat "$TMP/out")"
api alice POST /api/v1/move "{\"kind\":\"user\",\"names\":[\"nosuchuser$T\"],\"target\":\"$OU_A_REL\"}" >/dev/null; [[ $CODE == 404 ]] && ok "unknown object -> 404" || fail "move unknown -> $CODE"
api carol POST /api/v1/move "{\"kind\":\"user\",\"names\":[\"$SMOKE_USER\"],\"target\":\"CN=Users\"}" >/dev/null; [[ $CODE == 403 ]] && ok "viewer cannot move -> 403" || fail "viewer move -> $CODE"
# HTML forms: bulk move back with repeated names, flash on the Users page
code=$(curl -sk -b "$TMP/cj-form" -o /dev/null -w '%{http_code} %{redirect_url}' --data-urlencode "csrf=$FORM_CSRF" --data-urlencode "kind=user" --data-urlencode "back=/users" --data-urlencode "names=$SMOKE_USER" --data-urlencode "names=orgu$T" --data-urlencode "target=CN=Users" "$BASE/organization/move")
[[ $code == 303*"/users?ok="* ]] && ok "HTML bulk move form (2 users back to CN=Users) redirects with a flash" || fail "HTML move: $code"
podman exec dc1 samba-tool user show "orgu$T" 2>/dev/null | grep -q "^dn: CN=orgu$T,CN=Users," && ok "AD: users are back in CN=Users" || fail "HTML move result"
code=$(curl -sk -b "$TMP/cj-carol" -o /dev/null -w '%{http_code}' --data-urlencode "csrf=$(cat "$TMP/csrf-carol")" --data-urlencode "kind=user" --data-urlencode "names=$SMOKE_USER" --data-urlencode "target=$OU_A_REL" "$BASE/organization/move"); [[ $code == 403 ]] && ok "viewer HTML move -> 403" || fail "viewer HTML move -> $code"
code=$(curl -sk -b "$TMP/cj-form" -o /dev/null -w '%{http_code}' --data-urlencode "names=$SMOKE_USER" --data-urlencode "target=$OU_A_REL" "$BASE/organization/move"); [[ $code == 403 ]] && ok "HTML move without CSRF -> 403" || fail "HTML move without CSRF -> $code"
# rename / re-parent an OU; delete only when empty; protected flag
api alice PATCH "/api/v1/ous?ou=$(q "$MOVED")" '{"name":"Archive","description":"renamed"}' > "$TMP/ren.json"; [[ $CODE == 200 && $(jq_ 'd["rel"]' < "$TMP/ren.json") == "OU=Archive,$OU_A_REL" ]] && ok "rename OU=Moved -> OU=Archive (+description)" || fail "rename -> $CODE $(cat "$TMP/out")"
api alice PATCH "/api/v1/ous?ou=$(q "OU=Archive,$OU_A_REL")" "{\"parent\":\"$OU_B_REL\"}" > "$TMP/mvou.json"; [[ $CODE == 200 && $(jq_ 'd["rel"]' < "$TMP/mvou.json") == "OU=Archive,$OU_B_REL" ]] && ok "re-parent OU=Archive under OU=Staff" || fail "move OU -> $CODE $(cat "$TMP/out")"
api alice PATCH "/api/v1/ous?ou=$(q "$OU_A_REL")" "{\"parent\":\"$OU_B_REL\"}" >/dev/null; [[ $CODE == 409 ]] && ok "moving an OU into its own subtree -> 409" || fail "move into itself -> $CODE"
api alice DELETE "/api/v1/ous?ou=$(q "$OU_A_REL")" >/dev/null; [[ $CODE == 409 ]] && grep -q 'not empty' "$TMP/out" && ok "delete of a non-empty OU refused (409)" || fail "delete non-empty -> $CODE $(cat "$TMP/out")"
podman exec dc1 samba-tool ou list 2>/dev/null | grep -qx "$OU_A_REL" && ok "AD: the non-empty OU still exists" || fail "non-empty OU vanished"
podman exec dc1 samba-tool dsacl set --objectdn="OU=Archive,$OU_B_REL,DC=ad,DC=example,DC=com" --sddl='(D;;SDDT;;;WD)' >/dev/null 2>&1
api alice GET /api/v1/ous | python3 -c "import json,sys; o=[x for x in json.load(sys.stdin)['ous'] if x['rel']=='OU=Archive,$OU_B_REL'][0]; assert o['protected'] and not o['system'], o" && ok "protected-from-accidental-deletion flag detected" || fail "protected flag not detected"
api alice DELETE "/api/v1/ous?ou=$(q "OU=Archive,$OU_B_REL")" >/dev/null; [[ $CODE == 409 ]] && grep -q 'protected' "$TMP/out" && ok "delete of a protected (empty) OU refused" || fail "delete protected -> $CODE $(cat "$TMP/out")"
api alice PATCH "/api/v1/ous?ou=$(q "OU=Archive,$OU_B_REL")" '{"name":"Other"}' >/dev/null; [[ $CODE == 409 ]] && ok "rename of a protected OU refused" || fail "rename protected -> $CODE"
curl -sk -b "$TMP/cj-alice" "$BASE/organization?ou=$(q "OU=Archive,$OU_B_REL")" > "$TMP/orgp.html"
grep -q 'badge-warn">protected' "$TMP/orgp.html" && grep -q 'Protected from accidental deletion' "$TMP/orgp.html" && ok "HTML: protected badge and explanation" || fail "protected HTML"
podman exec dc1 samba-tool dsacl delete --objectdn="OU=Archive,$OU_B_REL,DC=ad,DC=example,DC=com" --sddl='(D;;SDDT;;;WD)' >/dev/null 2>&1
api alice DELETE "/api/v1/ous?ou=$(q "OU=Archive,$OU_B_REL")" >/dev/null; [[ $CODE == 200 ]] && ok "flag cleared: the empty OU is deleted" || fail "delete after clearing the flag -> $CODE $(cat "$TMP/out")"
# HTML organization page
curl -sk -b "$TMP/cj-alice" "$BASE/organization?ou=$(q "$OU_A_REL")" > "$TMP/org.html"
grep -q '<ul class="tree">' "$TMP/org.html" && grep -q '<details open><summary class="tree-row">' "$TMP/org.html" && grep -q "Smoke Org $T" "$TMP/org.html" && grep -q 'aria-current="true"' "$TMP/org.html" && ok "HTML tree: nested <details> (works without JS), selected node marked" || fail "organization tree HTML"
grep -q 'Group Policy links' "$TMP/org.html" && grep -q 'Group Policy Management' "$TMP/org.html" && grep -q 'href="/help/gpo-links"' "$TMP/org.html" && ok "HTML: GPO links card says GPOs are edited in GPMC, with a help link" || fail "GPO card HTML"
grep -q 'Only an empty OU can be deleted' "$TMP/org.html" && ok "HTML: Delete OU disabled with the reason while not empty" || fail "delete disabled reason"
curl -sk -b "$TMP/cj-carol" "$BASE/organization?ou=$(q "$OU_A_REL")" > "$TMP/orgv.html"
grep -q 'action="/organization' "$TMP/orgv.html" && fail "viewer sees organization forms" || ok "viewer: organization page has no forms"
code=$(curl -sk -b "$TMP/cj-form" -o /dev/null -w '%{http_code} %{redirect_url}' --data-urlencode "csrf=$FORM_CSRF" --data-urlencode "name=FormOU" --data-urlencode "parent=$OU_A_REL" --data-urlencode "description=via form" --data-urlencode "delegate_linux_join=1" "$BASE/organization/ous")
[[ $code == 303*"ok="* ]] && ok "HTML New OU form (with the Linux join delegation)" || fail "HTML create OU: $code"
api alice GET /api/v1/ous | python3 -c "import json,sys; o=[x for x in json.load(sys.stdin)['ous'] if x['rel']=='OU=FormOU,$OU_A_REL'][0]; assert o['join_delegations']==['svc-linux-join'] and o['description']=='via form', o" && ok "form-created OU has description and svc-linux-join delegation" || fail "form OU content"
code=$(curl -sk -b "$TMP/cj-form" -o /dev/null -w '%{http_code} %{redirect_url}' --data-urlencode "csrf=$FORM_CSRF" --data-urlencode "ou=OU=FormOU,$OU_A_REL" "$BASE/organization/ou/delete"); [[ $code == 303*"ok="* ]] && ok "HTML Delete OU form (empty OU)" || fail "HTML delete OU: $code"
pickers=0; for pg in users groups servers servers/onboard servers/windows/new teams/new; do curl -sk -b "$TMP/cj-alice" -o "$TMP/page" "$BASE/$pg"; grep -q 'name="new_ou"\|name="parent"' "$TMP/page" || { pickers=1; fail "OU picker missing on /$pg"; }; done; [[ $pickers == 0 ]] && ok "OU picker (select + create new OU inside it) on users, groups, servers, onboard, windows/new, teams/new"
# per-group computer OU in the inventory
api alice PUT /api/v1/hosts/groups/production/computer_ou "{\"ou\":\"$OU_A_REL\",\"new_ou\":\"Prod Servers\"}" > "$TMP/gou.json"; [[ $CODE == 200 ]] && grep -q 'join delegation to svc-linux-join set' "$TMP/gou.json" && ok "per-group computer OU set (OU created + delegated)" || fail "group computer OU -> $CODE $(cat "$TMP/out")"
grep -A3 '^        production:' "$ROOT/ansible/inventories/lab/hosts.yml" | grep -q "ad_computer_ou: OU=Prod Servers,$OU_A_REL" && ok "hosts.yml: production.vars.ad_computer_ou written" || fail "group var not in hosts.yml"
api alice GET /api/v1/hosts | python3 -c "import json,sys; hs={h['name']:h for h in json.load(sys.stdin)}; assert hs['client1']['vars']['ad_computer_ou']=='OU=Prod Servers,$OU_A_REL'; assert 'ad_computer_ou' not in hs['client3']['vars']" && ok "production hosts inherit the group's computer OU, staging does not" || fail "effective computer OU"
api alice PATCH "/api/v1/ous?ou=$(q "OU=Prod Servers,$OU_A_REL")" '{"name":"Prod"}' >/dev/null
grep -q "ad_computer_ou: OU=Prod,$OU_A_REL" "$ROOT/ansible/inventories/lab/hosts.yml" && ok "renaming the OU rewrites ad_computer_ou in hosts.yml" || fail "inventory did not follow the OU rename"
api alice PUT /api/v1/hosts/groups/production/computer_ou '{}' >/dev/null; [[ $CODE == 200 ]] && ! grep -q 'ad_computer_ou' <(sed -n '/^        production:/,/^        staging:/p' "$ROOT/ansible/inventories/lab/hosts.yml") && ok "per-group computer OU removed again" || fail "remove group computer OU"
[[ -z $(git -C "$ROOT" status --porcelain -- ansible/inventories/lab/hosts.yml) ]] && ok "hosts.yml changes were committed by adctl (tree clean)" || fail "hosts.yml has uncommitted changes"
api carol PUT /api/v1/hosts/groups/production/computer_ou '{"ou":"OU=Linux,OU=Computers"}' >/dev/null; [[ $CODE == 403 ]] && ok "viewer cannot change the computer OU -> 403" || fail "viewer computer OU -> $CODE"
api alice DELETE "/api/v1/ous?ou=$(q "OU=Prod,$OU_A_REL")" >/dev/null
# GPO links: only gPLink changes
GPO='{6AC1786C-016F-11D2-945F-00C04FB984F9}'
sysvol_sum() { podman exec dc1 sh -c 'cd /var/lib/samba/sysvol && find . -type f -exec sha256sum {} + | sort | sha256sum'; }
SV0=$(sysvol_sum)
api alice POST "/api/v1/ous/gpo-links?ou=$(q "$OU_A_REL")" "{\"gpo\":\"$GPO\",\"enforced\":true}" >/dev/null; [[ $CODE == 200 ]] && ok "link the Default Domain Controllers Policy to $OU_A_REL (enforced)" || fail "link GPO -> $CODE $(cat "$TMP/out")"
podman exec dc1 ldbsearch -H /var/lib/samba/private/sam.ldb -b "$OU_A_REL,DC=ad,DC=example,DC=com" -s base gPLink 2>/dev/null | sed -n '/^gPLink:/,/^$/p' | tr -d '\n ' | grep -qiF "gPLink:[LDAP://CN=$GPO,CN=Policies,CN=System,DC=ad,DC=example,DC=com;2]" && ok "AD: gPLink = [LDAP://CN=$GPO,…;2]" || fail "gPLink in AD"
api alice POST "/api/v1/ous/gpo-links?ou=$(q "$OU_A_REL")" "{\"gpo\":\"$GPO\",\"disabled\":true}" >/dev/null
api alice GET /api/v1/ous | python3 -c "import json,sys; o=[x for x in json.load(sys.stdin)['ous'] if x['rel']=='$OU_A_REL'][0]; l=o['gp_links']; assert len(l)==1 and l[0]['disabled'] and not l[0]['enforced'] and l[0]['name']=='Default Domain Controllers Policy', l" && ok "flags changed in place: link disabled, not enforced, name resolved" || fail "GPO link flags"
api alice POST "/api/v1/ous/gpo-links?ou=$(q "$OU_A_REL")" '{"gpo":"{00000000-0000-0000-0000-000000000000}"}' >/dev/null; [[ $CODE == 404 ]] && ok "linking an unknown GPO -> 404" || fail "unknown GPO -> $CODE"
api alice POST "/api/v1/ous/gpo-links?ou=$(q CN=Users)" "{\"gpo\":\"$GPO\"}" >/dev/null; [[ $CODE == 404 || $CODE == 400 || $CODE == 409 ]] && ok "GPO link on a built-in container refused ($CODE)" || fail "GPO on CN=Users -> $CODE"
api carol POST "/api/v1/ous/gpo-links?ou=$(q "$OU_A_REL")" "{\"gpo\":\"$GPO\"}" >/dev/null; [[ $CODE == 403 ]] && ok "viewer cannot link a GPO -> 403" || fail "viewer GPO -> $CODE"
api alice DELETE "/api/v1/ous/gpo-links?ou=$(q "$OU_A_REL")&gpo=$(q "$GPO")" >/dev/null; [[ $CODE == 200 ]] && ok "unlink" || fail "unlink -> $CODE $(cat "$TMP/out")"
podman exec dc1 ldbsearch -H /var/lib/samba/private/sam.ldb -b "$OU_A_REL,DC=ad,DC=example,DC=com" -s base gPLink 2>/dev/null | grep -qi '^gPLink:' && fail "gPLink still present after unlink" || ok "AD: gPLink attribute removed"
[[ $(sysvol_sum) == "$SV0" ]] && ok "SYSVOL untouched by link/flag/unlink (checksum of every file identical)" || fail "SYSVOL changed"
api alice GET /api/v1/ous | python3 -c "import json,sys; d=json.load(sys.stdin); assert [l['name'] for l in d['domain_links']]==['Default Domain Policy']" && ok "domain root link (Default Domain Policy) untouched" || fail "domain links changed"
# teams
TS=smk$T
api alice POST /api/v1/teams '{"name":"x","slug":"Bad Slug"}' >/dev/null; [[ $CODE == 400 ]] && ok "invalid team slug -> 400" || fail "bad slug -> $CODE"
api alice POST /api/v1/teams "{\"name\":\"Smoke Team $T\",\"slug\":\"$TS\",\"members\":[\"nosuch$T\"]}" >/dev/null; [[ $CODE == 400 ]] && ok "team with an unknown member -> 400 (nothing created)" || fail "team unknown member -> $CODE"
api carol POST /api/v1/teams "{\"name\":\"Smoke Team $T\",\"slug\":\"$TS\"}" >/dev/null; [[ $CODE == 403 ]] && ok "viewer cannot create a team -> 403" || fail "viewer team -> $CODE"
code=$(curl -sk -b "$TMP/cj-form" -o /dev/null -w '%{http_code} %{redirect_url}' --data-urlencode "csrf=$FORM_CSRF" --data-urlencode "name=Smoke Team $T" --data-urlencode "slug=$TS" --data-urlencode "description=smoke" --data-urlencode "create_list=1" --data-urlencode "manager=alice" --data-urlencode "members=$SMOKE_USER" --data-urlencode "members=orgu$T" "$BASE/teams")
[[ $code == 303*"/teams/$TS?ok="* ]] && ok "team wizard (HTML form): team created, redirect to its page" || fail "team wizard: $code"
api alice GET "/api/v1/teams/$TS" > "$TMP/team.json"
python3 -c "import json; t=json.load(open('$TMP/team.json')); assert t['ou']=='OU=Smoke Team $T,OU=Teams' and t['manager']=='alice' and t['description']=='smoke', t; g=t['group']; assert g['name']=='team-$TS' and g['gid']>=200000 and sorted(g['members'])==sorted(['$SMOKE_USER','orgu$T']) and g['ou']==t['ou'], g; l=t['list']; assert l['name']=='dl-$TS' and l['kind']=='distribution' and l['mail']=='$TS@$DOMAIN' and l['members']==['team-$TS'] and l['managed_by']=='alice', l" && ok "team: OU under OU=Teams, team-$TS (POSIX gid, 2 members), dl-$TS <$TS@$DOMAIN> containing the group, manager" || fail "team content: $(cut -c1-400 "$TMP/team.json")"
api alice GET /api/v1/ous | python3 -c "import json,sys; o={x['rel']:x for x in json.load(sys.stdin)['ous']}; assert o['OU=Smoke Team $T,OU=Teams']['team']=='$TS' and o['OU=Teams']['team'] is None" && ok "tree marks the team OU" || fail "team marker"
for _ in $(seq 1 20); do podman exec dc2 ldbsearch -H /var/lib/samba/private/sam.ldb "(sAMAccountName=team-$TS)" member 2>/dev/null | grep -q '^member:' && break; sleep 2; done
podman exec client1 sss_cache -E >/dev/null 2>&1; for _ in 1 2 3 4 5 6; do podman exec client1 id "$SMOKE_USER" 2>/dev/null | grep -q "(team-$TS)" && break; sleep 5; done
podman exec client1 id "$SMOKE_USER" 2>/dev/null | grep -q "(team-$TS)" && ok "client1: the team group is a Linux group of its member" || fail "client1 id lacks team-$TS: $(podman exec client1 id "$SMOKE_USER" 2>&1)"
curl -sk -b "$TMP/cj-alice" "$BASE/teams/$TS" > "$TMP/team.html"
grep -q "href=\"/permissions/team-$TS\"" "$TMP/team.html" && grep -q "$TS@$DOMAIN" "$TMP/team.html" && grep -q 'not named in the access policy yet' "$TMP/team.html" && ok "HTML team page: members, list, link to Group permissions, no-access note" || fail "team page HTML"
code=$(curl -sk -b "$TMP/cj-alice" -o /dev/null -w '%{http_code}' "$BASE/permissions/team-$TS"); [[ $code == 200 ]] && ok "Group permissions page exists for team-$TS" || fail "permissions/team -> $code"
curl -sk -b "$TMP/cj-alice" -o "$TMP/page" "$BASE/teams"; grep -q "href=\"/teams/$TS\"" "$TMP/page" && ok "Teams list shows the team" || fail "teams list"
api alice POST /api/v1/teams "{\"name\":\"Other $T\",\"slug\":\"$TS\"}" >/dev/null; [[ $CODE == 409 ]] && ok "duplicate team slug -> 409" || fail "duplicate team -> $CODE"
api alice DELETE "/api/v1/teams/$TS" >/dev/null; [[ $CODE == 409 ]] && grep -q 'still has 2 member' "$TMP/out" && ok "removing a team with members refused (409)" || fail "remove team with members -> $CODE $(cat "$TMP/out")"
api alice POST /api/v1/move "{\"kind\":\"user\",\"names\":[\"orgu$T\"],\"target\":\"OU=Smoke Team $T,OU=Teams\"}" >/dev/null
api alice DELETE "/api/v1/teams/$TS?remove_members=true" >/dev/null; [[ $CODE == 409 ]] && grep -q 'choose an OU to move them' "$TMP/out" && ok "team OU still holding an account: removal refused, offers to move it out" || fail "remove team with contents -> $CODE $(cat "$TMP/out")"
api carol DELETE "/api/v1/teams/$TS?remove_members=true" >/dev/null; [[ $CODE == 403 ]] && ok "viewer cannot remove a team -> 403" || fail "viewer remove team -> $CODE"
api alice DELETE "/api/v1/teams/$TS?remove_members=true&move_contents_to=$(q CN=Users)" > "$TMP/rmteam.json"; [[ $CODE == 200 ]] && ok "team removed after moving the account out and dropping the memberships" || fail "remove team -> $CODE $(cat "$TMP/out")"
podman exec dc1 samba-tool user show "orgu$T" 2>/dev/null | grep -q "^dn: CN=orgu$T,CN=Users," && podman exec dc1 samba-tool user show "$SMOKE_USER" >/dev/null 2>&1 && ok "accounts survive the team removal (moved back to CN=Users)" || fail "accounts after team removal"
podman exec dc1 samba-tool group show "team-$TS" >/dev/null 2>&1 && fail "team group still exists" || ok "AD: team group, list and OU are gone"
api alice GET "/api/v1/teams/$TS" >/dev/null; [[ $CODE == 404 ]] && ok "removed team -> 404" || fail "team after removal -> $CODE"
# clean up the organization test objects through the API (delete only works on empty OUs)
api alice POST /api/v1/move "{\"kind\":\"group\",\"names\":[\"$SMOKE_GROUP\"],\"target\":\"CN=Users\"}" >/dev/null
podman exec dc1 samba-tool group removemembers "$DL" "orgu$T" >/dev/null 2>&1
api alice DELETE "/api/v1/groups/$DL" >/dev/null; [[ $CODE == 200 ]] && ok "distribution list deleted" || fail "delete DL -> $CODE $(cat "$TMP/out")"
api alice DELETE "/api/v1/groups/linux-org-$T" >/dev/null; [[ $CODE == 200 ]] && ok "test group deleted" || fail "delete group -> $CODE $(cat "$TMP/out")"
api alice DELETE /api/v1/groups/linux-login-all >/dev/null; [[ $CODE == 409 ]] && ok "deleting a group the policy names -> 409" || fail "delete policy group -> $CODE"
podman exec dc1 samba-tool user delete "orgu$T" >/dev/null 2>&1
for o in "OU=Groups,$OU_A_REL" "$OU_B_REL" "$OU_A_REL" "OU=Teams"; do api alice DELETE "/api/v1/ous?ou=$(q "$o")" >/dev/null; [[ $CODE == 200 ]] || fail "cleanup: delete $o -> $CODE $(cat "$TMP/out")"; done
api alice GET /api/v1/ous | python3 -c "import json,sys; d=json.load(sys.stdin); assert not [o for o in d['ous'] if 'Smoke' in o['rel'] or o['rel']=='OU=Teams'], [o['rel'] for o in d['ous']]" && ok "organization test OUs removed (tree as before)" || fail "organization cleanup"
api alice GET '/api/v1/audit?limit=600' | python3 -c "import json,sys; a={e['action'] for e in json.load(sys.stdin)}; need={'ou.create','ou.update','ou.delete','ou.delegate','object.move','list.create','group.convert','group.delete','gpo.link','gpo.unlink','team.create','team.remove','inventory.computer_ou'}; assert need<=a, need-a" && ok "audit has ou.*, object.move, list.create, group.convert/delete, gpo.link/unlink, team.*, inventory.computer_ou" || fail "organization audit entries"

# ---- 4e. revoke now, mail contacts, per-host computer OU, Windows OU names, WinRM --
section "revoke now"
RG=linux-adctl-rv-$T
api alice POST /api/v1/groups "{\"name\":\"$RG\",\"description\":\"smoke revoke\"}" >/dev/null; [[ $CODE == 201 ]] && ok "group $RG created" || fail "create $RG -> $CODE $(cat "$TMP/out")"
api alice POST "/api/v1/groups/$RG/members" '{"member":"dave"}' > "$TMP/rv_add.json"; [[ $CODE == 200 ]] && grep -q 'replicated to dc2' "$TMP/rv_add.json" && ok "member add reports the push to the other DC ($(jq_ 'd["messages"][-1]' < "$TMP/rv_add.json"))" || fail "member add -> $CODE $(cat "$TMP/rv_add.json")"
podman exec dc2 samba-tool group listmembers "$RG" 2>/dev/null | grep -qx dave && ok "dc2 already has the membership when the request returns" || fail "dc2 does not have the membership yet"
# a lookup without a login may be cached for the revocation window: drop dave's entry so the clients cache the NEW membership now
for c in client1 client2; do podman exec $c sh -c 'sss_cache -u dave; id -nG dave' >/dev/null 2>&1; done
podman exec client1 id -nG dave | grep -qw "$RG" && podman exec client2 id -nG dave | grep -qw "$RG" && ok "client1 and client2 have cached dave's membership of $RG" || fail "clients do not see the membership"
podman exec -d client1 runuser -u dave -- sleep 600; podman exec -d client2 runuser -u dave -- sleep 600; sleep 1
podman exec client1 pgrep -u dave sleep >/dev/null && ok "dave has a running process on client1 (stands for an open session)" || fail "could not start a process as dave"
api carol POST /api/v1/users/dave/revoke-now '{}' >/dev/null; [[ $CODE == 403 ]] && ok "viewer cannot revoke -> 403" || fail "viewer revoke -> $CODE"
api alice POST /api/v1/users/dave/revoke-now '{"kill_sessions":true}' >/dev/null; [[ $CODE == 400 ]] && ok "ending sessions without confirmation -> 400" || fail "unconfirmed kill -> $CODE"
api alice POST /api/v1/users/nosuchuser/revoke-now '{}' >/dev/null; [[ $CODE == 404 ]] && ok "unknown user -> 404" || fail "unknown user -> $CODE"
api alice POST /api/v1/users/root/revoke-now '{}' >/dev/null; [[ $CODE == 404 || $CODE == 400 ]] && ok "root is not an AD user -> $CODE" || fail "root -> $CODE"
api alice POST /api/v1/users/dave/revoke-now '{"groups":["no-such-group"]}' >/dev/null; [[ $CODE == 404 ]] && ok "unknown group -> 404" || fail "unknown group -> $CODE"
api alice DELETE "/api/v1/groups/$RG/members/dave" > "$TMP/rv_rm.json"; [[ $CODE == 200 ]] && grep -q 'replicated to dc2' "$TMP/rv_rm.json" && ok "membership removed and replicated" || fail "member remove -> $CODE $(cat "$TMP/rv_rm.json")"
api alice POST /api/v1/users/dave/revoke-now "{\"groups\":[\"$RG\"],\"kill_sessions\":true,\"confirm\":\"dave\"}" > "$TMP/job.json"; [[ $CODE == 202 ]] && ok "revoke-now job started" || fail "revoke-now -> $CODE $(cat "$TMP/out")"
RJ=$(jq_ 'd["job"]["id"]' < "$TMP/job.json"); st=$(wait_job alice "$RJ")
# client4 (onboarded above with a sudo user whose password adctl does not keep) cannot be
# entered without that password: it must be reported as failed, the rest still done
if grep -q 'client4' "$ROOT/ansible/inventories/lab/hosts.yml"; then
  api alice GET "/api/v1/jobs/$RJ" | python3 -c "import json,sys; d=json.load(sys.stdin); o='\n'.join(d['output']); assert d['status']=='failed' and 'fatal: [client4]' in o and 'Missing sudo password' in o, d['status']" && ok "revoke-now job: client4 (needs a sudo password) reported as failed, job marked failed" || { fail "revoke-now job $st"; job_tail "$RJ" 25; }
else
  [[ $st == succeeded ]] && ok "revoke-now job succeeded" || { fail "revoke-now job $st"; job_tail "$RJ" 25; }
fi
api alice GET "/api/v1/jobs/$RJ" > "$TMP/rvjob.json"
python3 -c "import json; o='\n'.join(json.load(open('$TMP/rvjob.json'))['output']); assert 'replicated to dc2' in o, 'no replication line'; [None for c in ('client1','client2','client3') if ('REVOKE-NOW '+c) in o or (_ for _ in ()).throw(AssertionError(c))]; assert 'after ending sessions: 0' in o" && ok "job output: replication to dc2, one REVOKE-NOW line per host, sessions ended" || fail "job output incomplete"
podman exec client1 pgrep -u dave sleep >/dev/null || podman exec client2 pgrep -u dave sleep >/dev/null && fail "dave still has processes" || ok "dave's processes are gone on client1 and client2"
podman exec client1 id -nG dave | grep -qw "$RG" || podman exec client2 id -nG dave | grep -qw "$RG" && fail "a client still shows the removed membership right after revoke-now" || ok "id dave on client1/client2 no longer shows $RG immediately after the job (no cache wait)"
# an unreachable host is reported and fails the job, the others are still done
api alice POST /api/v1/hosts '{"name":"ghost9","group":"staging","join":false}' >/dev/null; [[ $CODE == 201 || $CODE == 200 || $CODE == 202 ]] && ok "inventory host ghost9 added (no such machine)" || fail "add ghost9 -> $CODE $(cat "$TMP/out")"
api alice POST /api/v1/users/dave/revoke-now '{}' > "$TMP/job.json"; RJ2=$(jq_ 'd["job"]["id"]' < "$TMP/job.json"); st=$(wait_job alice "$RJ2")
api alice GET "/api/v1/jobs/$RJ2" > "$TMP/rvjob2.json"
python3 -c "import json; o='\n'.join(json.load(open('$TMP/rvjob2.json'))['output']); assert 'ghost9' in o and ('UNREACHABLE' in o or 'unreachable=1' in o or 'FAILED' in o), o[-600:]; assert 'REVOKE-NOW client1' in o and 'sessions left running' in o" && [[ $st == failed ]] && ok "unreachable host: job failed, ghost9 named, reachable hosts still processed" || { fail "unreachable-host report (job $st)"; job_tail "$RJ2" 15; }
api alice DELETE "/api/v1/hosts/ghost9?group=staging" >/dev/null; [[ $CODE == 200 ]] && ok "ghost9 removed again" || fail "remove ghost9 -> $CODE"
grep -q ghost9 "$ROOT/ansible/inventories/lab/hosts.yml" && fail "ghost9 still in hosts.yml" || ok "hosts.yml has no ghost9"
curl -sk -b "$TMP/cj-alice" "$BASE/users" > "$TMP/users.html"; grep -q 'action="/users/dave/revoke-now"' "$TMP/users.html" && grep -q 'Also end running sessions' "$TMP/users.html" && ok "Users page: Revoke now form with the end-sessions checkbox" || fail "Users page lacks Revoke now"
curl -sk -b "$TMP/cj-alice" -o "$TMP/page" "$BASE/groups?ok=x&revoke=dave&rgroup=$RG"; grep -q 'id="revoke-offer"' "$TMP/page" && ok "offer 'Apply on all servers now?' after a removal" || fail "no revoke offer"
curl -sk -b "$TMP/cj-alice" -o "$TMP/page" "$BASE/users?ok=x&revoke=%3Cscript%3E"; grep -q 'id="revoke-offer"' "$TMP/page" && fail "offer rendered for an invalid name" || ok "offer not rendered for a non-account name"
curl -sk -b "$TMP/cj-carol" -o "$TMP/page" "$BASE/users?ok=x&revoke=dave"; grep -q 'id="revoke-offer"' "$TMP/page" && fail "viewer sees the revoke offer" || ok "viewer is not offered Revoke now"
curl -sk -b "$TMP/cj-alice" -o "$TMP/page" "$BASE/help/how-to"; grep -q 'id="revoke-now"' "$TMP/page" && ok "help: how-to#revoke-now" || fail "help anchor revoke-now"
podman exec dc1 samba-tool group delete "$RG" >/dev/null 2>&1

section "mail contacts"
CT=smk-contact-$T; DL=dl-smk-$T
api alice POST /api/v1/groups "{\"name\":\"$DL\",\"kind\":\"distribution\",\"mail\":\"$DL@$DOMAIN\"}" >/dev/null; [[ $CODE == 201 ]] && ok "distribution list $DL" || fail "create list -> $CODE $(cat "$TMP/out")"
api carol POST /api/v1/contacts "{\"name\":\"$CT\",\"mail\":\"$CT@partner.example\"}" >/dev/null; [[ $CODE == 403 ]] && ok "viewer cannot create a contact -> 403" || fail "viewer contact -> $CODE"
api alice POST /api/v1/contacts '{"name":"Bad Name","mail":"x@partner.example"}' >/dev/null; [[ $CODE == 400 ]] && ok "invalid contact name -> 400" || fail "bad contact name -> $CODE"
api alice POST /api/v1/contacts "{\"name\":\"$CT\",\"mail\":\"not-a-mail\"}" >/dev/null; [[ $CODE == 400 ]] && ok "invalid mail -> 400" || fail "bad mail -> $CODE"
api alice POST /api/v1/contacts "{\"name\":\"dave\",\"mail\":\"dave@partner.example\"}" >/dev/null; [[ $CODE == 409 || $CODE == 400 ]] && ok "contact named like a user -> $CODE" || fail "contact=user name -> $CODE"
api alice POST /api/v1/contacts "{\"name\":\"$CT\",\"mail\":\"$CT@partner.example\",\"display_name\":\"Jane Doe (Partner)\"}" >/dev/null; [[ $CODE == 201 ]] && ok "mail contact $CT created" || fail "create contact -> $CODE $(cat "$TMP/out")"
api alice POST /api/v1/contacts "{\"name\":\"$CT\",\"mail\":\"other-$T@partner.example\"}" >/dev/null; [[ $CODE == 409 ]] && ok "duplicate contact -> 409" || fail "duplicate contact -> $CODE"
api alice POST /api/v1/contacts "{\"name\":\"$CT-2\",\"mail\":\"$CT@partner.example\"}" >/dev/null; [[ $CODE == 409 ]] && ok "mail address already used -> 409" || fail "duplicate mail -> $CODE"
podman exec dc1 ldbsearch -H /var/lib/samba/private/sam.ldb "(&(objectClass=contact)(cn=$CT))" mail objectClass 2>/dev/null > "$TMP/ct.ldif"; grep -q "^mail: $CT@partner.example" "$TMP/ct.ldif" && ! grep -qi 'objectClass: user' "$TMP/ct.ldif" && ok "AD: contact object with mail, not an account" || fail "AD contact: $(head -5 "$TMP/ct.ldif")"
api alice POST "/api/v1/groups/$DL/members" "{\"member\":\"$CT\"}" > "$TMP/ctadd.json"; [[ $CODE == 200 ]] && grep -q "mail contact $CT added to $DL" "$TMP/ctadd.json" && ok "contact added to the distribution list" || fail "contact member add -> $CODE $(cat "$TMP/ctadd.json")"
api alice POST "/api/v1/groups/linux-app-readers/members" "{\"member\":\"$CT\"}" >/dev/null; [[ $CODE == 400 || $CODE == 409 ]] && ok "contact refused as member of a security group -> $CODE" || fail "contact into security group -> $CODE"
api alice GET /api/v1/groups | python3 -c "import json,sys; g=[x for x in json.load(sys.stdin) if x['name']=='$DL'][0]; assert g['contacts']==['$CT'] and g['members']==[], g" && ok "list shows the contact as a contact member" || fail "group listing"
api alice GET /api/v1/contacts | python3 -c "import json,sys; c=[x for x in json.load(sys.stdin) if x['name']=='$CT'][0]; assert c['lists']==['$DL'] and c['mail']=='$CT@partner.example' and c['display_name']=='Jane Doe (Partner)', c" && ok "GET contacts: mail, display name, lists" || fail "contacts listing"
podman exec dc1 ldbsearch -H /var/lib/samba/private/sam.ldb "(sAMAccountName=$DL)" member 2>/dev/null | grep -q "^member: CN=$CT," && ok "AD: the list's member attribute names the contact" || fail "AD member attribute"
podman exec client1 getent passwd "$CT" >/dev/null 2>&1 && fail "contact visible on Linux" || ok "contact is invisible on Linux (getent passwd)"
curl -sk -b "$TMP/cj-alice" "$BASE/groups" > "$TMP/groups.html"; grep -q "id=\"contact-$CT\"" "$TMP/groups.html" && grep -q 'tag-contact' "$TMP/groups.html" && grep -q 'action="/groups/contacts"' "$TMP/groups.html" && ok "Groups page: contact table, contact member tag, create form" || fail "Groups page lacks contacts"
api alice DELETE "/api/v1/groups/$DL/members/$CT" >/dev/null; [[ $CODE == 200 ]] && ok "contact removed from the list" || fail "contact member remove -> $CODE $(cat "$TMP/out")"
api alice POST "/api/v1/groups/$DL/members" "{\"member\":\"$CT\"}" >/dev/null
api alice DELETE "/api/v1/contacts/$CT" > "$TMP/ctdel.json"; [[ $CODE == 200 ]] && grep -q 'removed from 1 list' "$TMP/ctdel.json" && ok "contact deleted, membership removed with it" || fail "contact delete -> $CODE $(cat "$TMP/ctdel.json")"
api alice GET /api/v1/groups | python3 -c "import json,sys; g=[x for x in json.load(sys.stdin) if x['name']=='$DL'][0]; assert g['contacts']==[], g" && ok "list no longer has the contact" || fail "list still has the contact"
api alice DELETE "/api/v1/groups/$DL" >/dev/null; [[ $CODE == 200 ]] && ok "list deleted" || fail "delete list -> $CODE"
curl -sk -b "$TMP/cj-alice" -o "$TMP/page" "$BASE/help/distribution-lists"; grep -q 'id="mail-contacts"' "$TMP/page" && ok "help: distribution-lists#mail-contacts" || fail "help anchor mail-contacts"

section "computer OU of one existing host"
HOU=HostOU$T; HOUREL="OU=$HOU,OU=Linux,OU=Computers"
api carol PUT /api/v1/hosts/client2/computer_ou '{}' >/dev/null; [[ $CODE == 403 ]] && ok "viewer -> 403" || fail "viewer host ou -> $CODE"
api alice PUT /api/v1/hosts/nosuchhost/computer_ou '{"ou":"OU=Linux,OU=Computers"}' >/dev/null; [[ $CODE == 404 ]] && ok "unknown host -> 404" || fail "unknown host -> $CODE"
api alice PUT /api/v1/hosts/client2/computer_ou '{"ou":"CN=Computers"}' >/dev/null; [[ $CODE == 400 ]] && ok "a CN= container is refused -> 400" || fail "CN container -> $CODE"
api alice PUT /api/v1/hosts/client2/computer_ou "{\"ou\":\"OU=Linux,OU=Computers\",\"new_ou\":\"$HOU\",\"move_now\":true}" > "$TMP/hou.json"; [[ $CODE == 200 ]] && ok "client2: computer OU set to a new OU, object moved now" || fail "host ou -> $CODE $(cat "$TMP/out")"
grep -A3 '^ *client2:' "$ROOT/ansible/inventories/lab/hosts.yml" | grep -q "ad_computer_ou: $HOUREL" && ok "hosts.yml: client2 has its own ad_computer_ou" || fail "hosts.yml not updated: $(grep -A3 'client2:' "$ROOT/ansible/inventories/lab/hosts.yml" | tr '\n' ' ')"
podman exec dc1 samba-tool computer show client2 2>/dev/null | grep -qi "^dn: CN=client2,$HOUREL," && ok "AD: CLIENT2 is now in $HOUREL" || fail "AD: client2 not moved: $(podman exec dc1 samba-tool computer show client2 2>/dev/null | head -1)"
podman exec client2 adcli testjoin --domain=$DOMAIN >/dev/null 2>&1 && podman exec client2 id alice >/dev/null 2>&1 && ok "client2 still joined after the move (testjoin, id alice)" || fail "client2 broken after the move"
git -C "$ROOT" log -1 --format=%s | grep -q 'ad_computer_ou of host client2' && ok "inventory change committed" || fail "no commit: $(git -C "$ROOT" log -1 --format=%s)"
api alice GET /api/v1/hosts | python3 -c "import json,sys; h=[x for x in json.load(sys.stdin) if x['name']=='client2'][0]; assert h['vars']['ad_computer_ou']=='$HOUREL', h['vars']" && ok "API: client2 reports the new OU" || fail "API host vars"
curl -sk -b "$TMP/cj-alice" -o "$TMP/page" "$BASE/servers"; grep -q 'id="host-computer-ou"' "$TMP/page" && ok "Servers page: per-host computer OU form" || fail "Servers page lacks the host form"
api alice POST /api/v1/move '{"kind":"computer","names":["client2"],"target":"OU=Linux,OU=Computers"}' >/dev/null; [[ $CODE == 200 ]] && ok "client2 moved back" || fail "move back -> $CODE $(cat "$TMP/out")"
api alice PUT /api/v1/hosts/client2/computer_ou '{}' > "$TMP/hou2.json"; [[ $CODE == 200 ]] && ! grep -A3 '^ *client2:' "$ROOT/ansible/inventories/lab/hosts.yml" | grep -q "ad_computer_ou: $HOUREL" && ok "client2 inherits again (own value removed from hosts.yml)" || fail "inherit -> $CODE"
api alice DELETE "/api/v1/ous?ou=$(q "$HOUREL")" >/dev/null; [[ $CODE == 200 ]] && ok "test OU deleted" || fail "delete $HOUREL -> $CODE $(cat "$TMP/out")"
git -C "$ROOT" diff --quiet HEAD -- ansible/inventories/lab/hosts.yml && ok "hosts.yml committed state is clean" || fail "hosts.yml has uncommitted changes"

section "Windows OU names (same rule as the Organization page) and WinRM remote mode"
WIN2=SMK2-$T; WOU="OU=R&D (Lab #2) $T,OU=Windows,OU=Computers"
python3 -c 'import json,sys; print(json.dumps({"name": sys.argv[1], "ou": sys.argv[2]}))' "$WIN2" "$WOU" > "$TMP/win2req.json"
api alice POST /api/v1/windows "$(cat "$TMP/win2req.json")" > "$TMP/win3.json"; [[ $CODE == 201 ]] && ok "pre-staged $WIN2 in an OU named 'R&D (Lab #2) $T'" || fail "windows create with special OU -> $CODE $(cat "$TMP/out")"
podman exec dc1 samba-tool computer show "$WIN2" 2>/dev/null | grep -qF "dn: CN=$WIN2,${WOU//#/\\#}," && podman exec dc1 ldbsearch -H /var/lib/samba/private/sam.ldb -b "DC=ad,DC=example,DC=com" "(&(objectClass=organizationalUnit)(ou=R&D \\28Lab #2\\29 $T))" ou 2>/dev/null | grep -qxF "ou: R&D (Lab #2) $T" && ok "AD: account is in exactly that OU (ou attribute 'R&D (Lab #2) $T')" || fail "AD dn: $(podman exec dc1 samba-tool computer show "$WIN2" 2>/dev/null | head -1)"
python3 -c 'import json,sys; print(json.dumps({"name": sys.argv[1], "ou": "OU=a\\,b,OU=Windows,OU=Computers"}))' "X$WIN2" > "$TMP/win2bad.json"
api alice POST /api/v1/windows "$(cat "$TMP/win2bad.json")" >/dev/null; [[ $CODE == 400 ]] && ok "an escaped comma in an OU name is refused -> 400" || fail "escaped comma -> $CODE"
api carol POST "/api/v1/windows/$WIN2/winrm/probe" '{"address":"10.0.11.14","port":8443}' >/dev/null; [[ $CODE == 403 ]] && ok "viewer cannot probe -> 403" || fail "viewer probe -> $CODE"
api alice POST "/api/v1/windows/$WIN2/winrm/probe" '{"address":"10.0.11.14; id","port":8443}' >/dev/null; [[ $CODE == 400 ]] && ok "invalid address -> 400" || fail "bad address -> $CODE"
api alice POST "/api/v1/windows/$WIN2/winrm/probe" '{"address":"10.89.250.21","port":5986}' > "$TMP/pr0.json"; [[ $CODE == 400 ]] && grep -q 'no WinRM HTTPS listener' "$TMP/pr0.json" && ok "no listener -> 400 with an explanation" || fail "probe closed port -> $CODE $(cat "$TMP/pr0.json")"
# adctl's own HTTPS port stands in for a TLS listener: the probe must return its certificate fingerprint
api alice POST "/api/v1/windows/$WIN2/winrm/probe" '{"address":"10.0.11.14","port":8443}' > "$TMP/pr1.json"; [[ $CODE == 200 ]] && ok "probe of a TLS listener" || fail "probe -> $CODE $(cat "$TMP/out")"
WFP=$(jq_ 'd["fingerprint"]' < "$TMP/pr1.json")
REALFP=$(echo | openssl s_client -connect 10.0.11.14:8443 2>/dev/null | openssl x509 -outform der 2>/dev/null | sha256sum | cut -d' ' -f1)
[[ ${#WFP} == 64 && $WFP == "$REALFP" ]] && python3 -c "import json; d=json.load(open('$TMP/pr1.json')); assert d['pin'] in ('new','known') and d['https'] and ':' in d['fingerprint_display'] and 'Get-FileHash' in d['verify_command'], d" && ok "fingerprint equals the certificate's SHA-256 (openssl), pin state 'new'" || fail "fingerprint $WFP vs $REALFP"
python3 -c 'import json,sys; print(json.dumps({"address":"10.0.11.14","port":8443,"https":True,"fingerprint":"zz","username":"Administrator","password":open(sys.argv[1]).read().strip()}))' "$TMP/smoke_pw" > "$TMP/wj_bad.json"
api alice POST "/api/v1/windows/$WIN2/winrm/join" "$(cat "$TMP/wj_bad.json")" >/dev/null; [[ $CODE == 400 ]] && ok "join without a valid fingerprint -> 400" || fail "bad fingerprint -> $CODE"
python3 -c 'import json,sys; print(json.dumps({"address":"10.0.11.14","port":8443,"https":True,"fingerprint":sys.argv[2],"username":"Administrator","password":open(sys.argv[1]).read().strip()}))' "$TMP/smoke_pw" "$WFP" > "$TMP/wj.json"
api carol POST "/api/v1/windows/$WIN2/winrm/join" "$(cat "$TMP/wj.json")" >/dev/null; [[ $CODE == 403 ]] && ok "viewer cannot join -> 403" || fail "viewer join -> $CODE"
api alice POST "/api/v1/windows/NOSUCH-$T/winrm/join" "$(cat "$TMP/wj.json")" >/dev/null; [[ $CODE == 404 ]] && ok "unknown machine -> 404" || fail "unknown machine -> $CODE"
api alice POST "/api/v1/windows/$WIN2/winrm/join" "$(cat "$TMP/wj.json")" > "$TMP/job.json"; [[ $CODE == 202 ]] && ok "remote join job started (target is not a WinRM server)" || fail "winrm join -> $CODE $(cat "$TMP/out")"
WJ=$(jq_ 'd["job"]["id"]' < "$TMP/job.json"); st=$(wait_job alice "$WJ"); api alice GET "/api/v1/jobs/$WJ" > "$TMP/wjob.json"
python3 -c "import json; d=json.load(open('$TMP/wjob.json')); o='\n'.join(d['output']); assert d['status']=='failed' and d['kind']=='windows_join', d['status']; assert 'certificate pinned' in o and 'WinRM connection or logon failed' in o, o[-500:]; assert 'credentials and script on stdin' in o" && ok "job: pinned connection attempted, fails cleanly with 'WinRM connection or logon failed'" || { fail "winrm job ($st)"; job_tail "$WJ" 12; }
grep -qF -- "$(cat "$TMP/smoke_pw")" "$ADMIN_STATE/jobs/$WJ.log" "$ADMIN_STATE/audit.jsonl" "$ADMIN_STATE/winrm_pins.json" 2>/dev/null && fail "WinRM PASSWORD LEAKED to job log/audit/pins" || ok "the WinRM password is in no job log, audit entry or pin file"
grep -q "MachinePassword" "$ADMIN_STATE/jobs/$WJ.log" && fail "join script text in the job log" || ok "the join script (one-time machine password) is not in the job log"
api alice POST "/api/v1/windows/$WIN2/winrm/probe" '{"address":"10.0.11.14","port":8443}' | jq_ 'd["pin"]' | grep -qx known && ok "the confirmed certificate is remembered (pin state 'known')" || fail "pin not remembered"
curl -sk -b "$TMP/cj-alice" "$BASE/servers/windows/$WIN2" > "$TMP/w2.html"; grep -q 'id="winrm"' "$TMP/w2.html" && grep -q 'action="/servers/windows/'"$WIN2"'/winrm/probe"' "$TMP/w2.html" && ok "machine page: WinRM card, step 1 form" || fail "machine page lacks the WinRM card"
curl -sk -b "$TMP/cj-alice" "$BASE/servers/windows/$WIN2?wa=10.0.11.14&wp=8443&ws=https&wf=$WFP&wpin=changed" > "$TMP/w3.html"; grep -q 'id="winrm-fp"' "$TMP/w3.html" && grep -q 'is not the one confirmed earlier' "$TMP/w3.html" && grep -q 'name="password" type="password"' "$TMP/w3.html" && ok "machine page: fingerprint, changed-certificate warning, credentials form" || fail "machine page step 2"
curl -sk -b "$TMP/cj-alice" -o "$TMP/page" "$BASE/servers/windows/$WIN2?wa=10.0.11.14&wp=5985&ws=http"; grep -q "identity cannot be verified" "$TMP/page" && ok "HTTP mode states that the machine's identity is not verified" || fail "HTTP warning missing"
curl -sk -b "$TMP/cj-carol" -o "$TMP/page" "$BASE/servers/windows/$WIN2"; grep -q 'id="winrm"' "$TMP/page" && fail "viewer sees the WinRM card" || ok "viewer does not get the WinRM card"
api alice DELETE "/api/v1/windows/$WIN2" >/dev/null; [[ $CODE == 200 ]] && ok "$WIN2 removed" || fail "remove $WIN2 -> $CODE"
api alice DELETE "/api/v1/ous?ou=$(q "$WOU")" >/dev/null; [[ $CODE == 200 ]] && ok "OU 'R&D (Lab #2) $T' deleted" || fail "delete special OU -> $CODE $(cat "$TMP/out")"
curl -sk -b "$TMP/cj-alice" -o "$TMP/page" "$BASE/help/macos"; grep -q 'Built, not verified' "$TMP/page" && ok "help: macOS page says built, not verified" || fail "help macos page"
curl -sk -b "$TMP/cj-alice" -o "$TMP/page" "$BASE/help/windows"; grep -q 'LocalAccountTokenFilterPolicy' "$TMP/page" && ok "help: WinRM remote mode documented" || fail "help windows remote mode"
api alice GET '/api/v1/audit?limit=400' | python3 -c "import json,sys; a={e['action'] for e in json.load(sys.stdin)}; need={'user.revoke_now','contact.create','contact.delete','inventory.host_computer_ou','windows.winrm_join'}; assert need<=a, need-a" && ok "audit has revoke_now, contact.*, host_computer_ou, winrm_join" || fail "audit incomplete for the new actions"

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
curl -sk -b "$TMP/cj-carol" -o "$TMP/page" "$BASE/dcs/backups"; grep -q 'viewers cannot change backup settings' "$TMP/page" && ok "viewer sees the Backups page read-only" || fail "viewer backups page"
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
curl -sk -b "$TMP/cj-alice" -o "$TMP/page" "$BASE/dcs"; grep -q 'Set up backups' "$TMP/page" && ok "DCs page shows 'Set up backups' instead of Run backup" || fail "dcs page CTA"
curl -sk -b "$TMP/cj-alice" -o "$TMP/page" "$BASE/"; grep -q 'not set up' "$TMP/page" && ok "dashboard tile says backups are not set up" || fail "dashboard tile"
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
  for o in "OU=$PROD_NAME,OU=Linux,OU=Computers" "OU=$PROD_NAME,OU=$SRV_NAME" "OU=$SRV_NAME"; do
    api alice DELETE "/api/v1/ous?ou=$(python3 -c 'import urllib.parse,sys; print(urllib.parse.quote(sys.argv[1], safe=""))' "$o")" >/dev/null; [[ $CODE == 200 ]] && ok "computer OU $o deleted (empty)" || fail "delete $o -> $CODE $(cat "$TMP/out")"
  done
  podman exec dc1 samba-tool dns delete localhost $DOMAIN client4 A $CLIENT4_IP -P >/dev/null 2>&1 || true
  podman exec dc1 samba-tool computer delete "$WIN" >/dev/null 2>&1 || true
  podman exec dc1 samba-tool user delete "$SMOKE_USER" >/dev/null 2>&1 && ok "smoke user deleted" || fail "user delete"
  podman exec dc1 samba-tool group delete "$SMOKE_GROUP" >/dev/null 2>&1 && ok "smoke group deleted" || fail "group delete"
  api alice POST /api/v1/logout >/dev/null
fi

printf '\n== result: %d passed, %d failed\n' "$PASS" "$FAIL"
[[ $FAIL == 0 ]]
