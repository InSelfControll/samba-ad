#!/bin/bash
# Seed the K8s-hosted domain exactly like the Podman lab (tests/lab/lab.sh seed): POSIX ID
# range, groups, test users, delegated join account on OU=Linux,OU=Computers. Runs on the
# PDC emulator pod with kubectl exec; passwords travel on stdin only.
set -euo pipefail
. "$(dirname "$0")/env.sh"
umask 077
genpw() { python3 -c 'import secrets,string; a=string.ascii_letters+string.digits; print("K8s-"+"".join(secrets.choice(a) for _ in range(18))+"-4z")'; }
for f in join_password user_alice user_bob user_carol user_erin user_frank; do
  [[ -s secrets/$f ]] || genpw > "$PILOT_DIR/secrets/$f"
done
X() { k -n samba-ad exec -i samba-dc-dc1-0 -c samba -- "$@"; }
X adposix range set --uid 200000-299999 --gid 200000-299999
X adposix group ensure linux-users --description "Default POSIX primary group"
for g in linux-login-all linux-login-production linux-admins-production linux-app-readers linux-app-writers; do
  X adposix group ensure $g
done
for u in alice bob carol erin frank; do
  X adposix user ensure $u --given "${u^}" --surname K8s --password-stdin < "$PILOT_DIR/secrets/user_$u"
done
X adposix member add linux-login-production alice bob carol frank
X adposix member add linux-admins-production alice
X adposix member add linux-app-writers bob
X adposix member add linux-app-readers carol
X adposix user disable frank
# erin: POSIX user without a login group -> must be denied
py=$(sed -n "/^  py=\$(cat <<'PY'$/,/^PY$/p" "$REPO/tests/lab/lab.sh" | sed '1d;$d')
[[ -n $py ]] || { echo "could not extract the join-delegation snippet from tests/lab/lab.sh" >&2; exit 1; }
X python3 -c "$py" < "$PILOT_DIR/secrets/join_password"
for u in alice bob carol erin frank; do X adposix show $u | tr '\n' ' '; echo; done
