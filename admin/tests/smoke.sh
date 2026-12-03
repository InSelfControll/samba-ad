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
for p in users groups policy permissions servers dcs jobs audit help; do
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

# ---- 5. DCs and backup --------------------------------------------------------
section "DCs"
api alice GET /api/v1/dcs > "$TMP/dcs.json"; [[ $CODE == 200 ]] && ok "GET dcs" || fail "GET dcs -> $CODE"
python3 -c "import json; d=json.load(open('$TMP/dcs.json')); assert all(x['healthy'] and x['replication_ok'] for x in d['dcs']), d['dcs']; assert len(d['fsmo'])==7" && ok "dc1/dc2 healthy, replication ALL GOOD, 7 FSMO roles" || fail "dc status"
api alice GET /api/v1/dcs/audit | jq_ 'd["ok"]' | grep -q True && ok "adposix audit: no problems" || fail "adposix audit reports problems"
latest_before=$(ls -1t /var/lib/adlab/offhost/*.tar.gpg 2>/dev/null | head -1)
JID=$(start_job alice /api/v1/dcs/backup); st=$(wait_job alice "$JID"); [[ $st == succeeded ]] && ok "backup job succeeded ($JID)" || { fail "backup $st"; job_tail "$JID"; }
latest_after=$(ls -1t /var/lib/adlab/offhost/*.tar.gpg 2>/dev/null | head -1)
[[ -n $latest_after && $latest_after != "$latest_before" && -s $latest_after.sha256 ]] && ok "new bundle $(basename "$latest_after") with checksum" || fail "no new backup bundle"
api alice GET /api/v1/dcs | jq_ 'd["latest_backup"]["age_seconds"]' | awk '{exit !($1 < 300)}' && ok "API reports latest backup age < 5 min" || fail "latest backup age"

# ---- 6. audit hygiene ---------------------------------------------------------
section "audit"
api alice GET '/api/v1/audit?limit=1000' > "$TMP/audit.json"
python3 -c "import json; a=json.load(open('$TMP/audit.json')); acts={e['action'] for e in a}; need={'login','user.create','user.set_password','group.create','group.member_add','policy.replace','job.policy_apply','host.add','job.dc_backup'}; assert need <= acts, need-acts; assert any(e['action']=='login' and e['result']=='denied' for e in a)" && ok "audit log has entries for every action incl. denied logins" || fail "audit log incomplete"
leak=0
for f in "$TMP/smoke_pw" "$TMP/smoke_pw2" "$STATE"/user_*; do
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
  podman exec dc1 samba-tool user delete "$SMOKE_USER" >/dev/null 2>&1 && ok "smoke user deleted" || fail "user delete"
  podman exec dc1 samba-tool group delete "$SMOKE_GROUP" >/dev/null 2>&1 && ok "smoke group deleted" || fail "group delete"
  api alice POST /api/v1/logout >/dev/null
fi

printf '\n== result: %d passed, %d failed\n' "$PASS" "$FAIL"
[[ $FAIL == 0 ]]
