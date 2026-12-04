#!/bin/bash
# Login matrix for the SSSD access provider (docs/linux-clients.md#access-provider):
# password AND public-key SSH logins for every account state, from one lab
# client to another. Prints one line per case: "<user> <method> <state>: allow|deny".
#   access-matrix.sh ORIGIN TARGET      (e.g. client1 client3)
# Expects the fixtures of tests/acceptance.sh / lab.sh seed: alice (login),
# erin (no login group), dave (login-all; disabled during the test), hank
# (accountExpires in the past), gina (member of linux-login-nested only, which
# is nested in linux-login-all); the shared test key /root/keys/testkey on
# ORIGIN, authorized for those users on TARGET; password files /root/pw/<user>.
set -uo pipefail
ORIGIN=$1 TARGET=$2 DOMAIN=${DOMAIN:-ad.example.com}
host=$TARGET; [[ $TARGET == *.* ]] || host=$TARGET.$DOMAIN
pw_login() { # user -> output
  podman exec -e PWFILE=/root/pw/$1 -e SSH_ASKPASS=/usr/local/bin/askpass-file -e SSH_ASKPASS_REQUIRE=force -e DISPLAY=none "$ORIGIN" \
    sh -c "setsid -w ssh -o LogLevel=INFO -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
      -o PubkeyAuthentication=no -o GSSAPIAuthentication=no -o NumberOfPasswordPrompts=1 -o ConnectTimeout=10 \
      -o PreferredAuthentications=keyboard-interactive $1@$host 'echo LOGIN-OK' < /root/pw/$1" 2>&1 | grep -v 'Permanently added'
}
key_login() { # user -> output
  podman exec "$ORIGIN" sh -c "ssh -o LogLevel=INFO -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
      -i /root/keys/testkey -o IdentitiesOnly=yes -o PreferredAuthentications=publickey -o PasswordAuthentication=no \
      -o KbdInteractiveAuthentication=no -o GSSAPIAuthentication=no -o ConnectTimeout=10 -o BatchMode=yes $1@$host 'echo LOGIN-OK'" 2>&1 | grep -v 'Permanently added'
}
verdict() { [[ $1 == *LOGIN-OK* ]] && echo allow || echo deny; }
row() { # user method state output
  local v; v=$(verdict "$4")
  printf '%-6s %-8s %-28s %-5s  %s\n' "$1" "$2" "$3" "$v" "$(echo "$4" | grep -v '^$' | grep -vi 'authenticated to\|Connection to\|Transferred\|Bytes per second' | tail -1 | cut -c1-110)"
}
case_user() { # user state
  row "$1" password "$2" "$(pw_login "$1")"
  row "$1" key "$2" "$(key_login "$1")"
}
echo "# $ORIGIN -> $TARGET ($(podman exec "$TARGET" grep -E '^access_provider' /etc/sssd/sssd.conf | tr -d ' '), $(podman exec "$TARGET" sssd --version 2>/dev/null | sed 's/^/sssd /'))"
case_user alice "allowed (login group)"
case_user erin "no login group"
case_user gina "nested group only"
case_user hank "accountExpires in the past"
uac0=$(podman exec dc1 sh -c "ldbsearch -H /var/lib/samba/private/sam.ldb '(sAMAccountName=dave)' userAccountControl 2>/dev/null | sed -n 's/^userAccountControl: //p'")
case_user dave "enabled (login-all)"
podman exec dc1 adposix user disable dave >/dev/null
for _ in $(seq 1 30); do [[ $(podman exec dc2 sh -c "ldbsearch -H /var/lib/samba/private/sam.ldb '(sAMAccountName=dave)' userAccountControl 2>/dev/null | sed -n 's/^userAccountControl: //p'") == $((uac0 | 2)) ]] && break; sleep 2; done
case_user dave "DISABLED"
podman exec dc1 adposix user enable dave >/dev/null
for _ in $(seq 1 30); do [[ $(podman exec dc2 sh -c "ldbsearch -H /var/lib/samba/private/sam.ldb '(sAMAccountName=dave)' userAccountControl 2>/dev/null | sed -n 's/^userAccountControl: //p'") == "$uac0" ]] && break; sleep 2; done
row dave password "re-enabled" "$(pw_login dave)"
