#!/bin/bash
# Domain data the client checks need, created THROUGH THE WEB APP (adposix inside
# the DC pod, driven by adctl's JSON API as webadmin): the test users that the
# other domains have and the K8s domain lacked, with the same roles.
#   dave     linux-login-all                 (staging hosts allow login-all only)
#   k8suser  linux-login-all                 (the Windows RDP test user)
# alice/bob/carol/erin/frank already exist (50-seed.sh). Passwords are generated
# into the git-ignored secrets/ and travel on stdin/in request bodies only.
# Idempotent: existing users/memberships are left alone.
set -euo pipefail
. "$(dirname "$0")/env.sh"
umask 077
genpw() { python3 -c 'import secrets,string; a=string.ascii_letters+string.digits; print("K8s-"+"".join(secrets.choice(a) for _ in range(18))+"-7q")'; }
[[ $(alogin) == 200 ]] || { echo "webadmin login failed"; exit 1; }
api GET /api/v1/users > "$CL_DIR/tmp/users.json"
have_user() { python3 -c 'import json,sys; sys.exit(0 if any(u["name"]==sys.argv[2] for u in json.load(open(sys.argv[1]))) else 1)' "$CL_DIR/tmp/users.json" "$1"; }
for spec in "dave:Dave:Staging:linux-login-all" "k8suser:K8s:User:linux-login-all"; do
  IFS=: read -r u given sn grp <<<"$spec"
  [[ -s $SEC/user_$u ]] || genpw > "$SEC/user_$u"
  if have_user "$u"; then echo "$u: exists"; else
    python3 -c 'import json,sys; print(json.dumps({"name":sys.argv[1],"password":open(sys.argv[2]).read().rstrip("\r\n"),"given":sys.argv[3],"surname":sys.argv[4]}))' "$u" "$SEC/user_$u" "$given" "$sn" > "$CL_DIR/tmp/req.json"
    api POST /api/v1/users "@$CL_DIR/tmp/req.json" | python3 -c 'import json,sys; d=json.load(sys.stdin); print(" | ".join(d.get("messages",[])))' || true
    [[ $CODE == 200 || $CODE == 201 ]] || { echo "create $u -> $CODE $(cat "$CL_DIR/tmp/out")"; exit 1; }
    rm -f "$CL_DIR/tmp/req.json"
  fi
  if DC samba-tool group listmembers "$grp" | grep -qx "$u"; then echo "$u already in $grp"; else
    api POST "/api/v1/groups/$grp/members" "{\"member\":\"$u\"}" | jq_ '" ".join(d.get("messages",[]))'
    [[ $CODE == 200 ]] || { echo "member add $u -> $CODE"; exit 1; }
  fi
done
for u in dave k8suser; do DC adposix show "$u" | tr '\n' ' '; echo; done
echo "credentials: $SEC/user_dave, $SEC/user_k8suser"
