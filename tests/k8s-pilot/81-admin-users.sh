#!/bin/bash
# Accounts for the web admin of the K8s-hosted domain: the two adctl role groups
# (what `adctl install` seeds) and one member of each. Passwords are generated
# into the git-ignored secrets/ (user_webadmin, user_webviewer) and travel on
# stdin only. Idempotent (adposix ... ensure).
set -euo pipefail
. "$(dirname "$0")/env.sh"
umask 077
genpw() { python3 -c 'import secrets,string; a=string.ascii_letters+string.digits; print("K8s-"+"".join(secrets.choice(a) for _ in range(18))+"-4z")'; }
for f in user_webadmin user_webviewer; do [[ -s $PILOT_DIR/secrets/$f ]] || genpw > "$PILOT_DIR/secrets/$f"; done
X() { k -n samba-ad exec -i samba-dc-dc1-0 -c samba -- "$@"; }
X adposix group ensure linux-identity-admins --description "adctl web admin: read-write"
X adposix group ensure linux-identity-viewers --description "adctl web admin: read-only"
X adposix user ensure webadmin --given Web --surname Admin --password-stdin < "$PILOT_DIR/secrets/user_webadmin"
X adposix user ensure webviewer --given Web --surname Viewer --password-stdin < "$PILOT_DIR/secrets/user_webviewer"
X adposix member add linux-identity-admins webadmin
X adposix member add linux-identity-viewers webviewer
for u in webadmin webviewer; do X adposix show $u | tr '\n' ' '; echo; done
echo "credentials: tests/k8s-pilot/secrets/user_webadmin, tests/k8s-pilot/secrets/user_webviewer"
