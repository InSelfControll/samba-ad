#!/bin/bash
# Disposable Podman lab for acceptance testing. NOT a production deployment
# (production uses the Quadlets in podman/quadlet and the samba_dc_podman role).
#
#   lab.sh up        network, secrets, DC1 provision + start, seed, clients
#   lab.sh dc2       join + start DC2 (phase C)
#   lab.sh ansible   run the Linux client playbook against the lab clients
#   lab.sh down      remove containers, network and lab volumes
set -euo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../.." && pwd)
STATE=$HERE/state
VOL=${LAB_VOL:-/var/lib/adlab/lab}
NET=adlab
SUBNET=10.89.250.0/24
DC1_IP=10.89.250.10
DC2_IP=10.89.250.11
REALM=AD.EXAMPLE.COM
DOMAIN=ad.example.com
NETBIOS=EXAMPLE
# shellcheck source=/dev/null
. "$ROOT/image/versions.env"
IMG=$IMAGE_NAME:$IMAGE_TAG
# The lab network is --internal (no egress). Its gateway is the only upstream
# the DC can be given; nothing outside the lab is resolvable, as intended.
FORWARDER=10.89.250.1

log() { printf '\n== %s\n' "$*"; }
genpw() { python3 -c 'import secrets,string; a=string.ascii_letters+string.digits; print("Lab-"+"".join(secrets.choice(a) for _ in range(20))+"-9x")'; }

# Fixed MAC per DC IP (02:00 + IPv4 hex), as the production Quadlet and the K8s
# manifests do: a restarted DC with a new random MAC leaves every client with a
# stale ARP entry for the DC IP (C03, docs/linux-clients.md#failover).
lab_mac() { local a b c d; IFS=. read -r a b c d <<<"$1"; printf '02:00:%02x:%02x:%02x:%02x' "$a" "$b" "$c" "$d"; }

dc_run() { # name ip state-subdir
  podman run -d --name "$1" --hostname "$1.$DOMAIN" \
    --network $NET --ip "$2" --mac-address "$(lab_mac "$2")" --dns "$2" --dns-search $DOMAIN \
    --cap-drop ALL \
    --cap-add CHOWN,DAC_OVERRIDE,FOWNER,FSETID,KILL,SETGID,SETUID,SETPCAP,NET_BIND_SERVICE,SYS_CHROOT,SYS_ADMIN \
    --security-opt no-new-privileges \
    -e NTP_ALLOW=$SUBNET \
    --health-cmd /usr/local/sbin/dc-health --health-interval 30s --health-start-period 60s \
    -v "$VOL/$3/state:/var/lib/samba:Z" -v "$VOL/$3/etc:/etc/samba:Z" \
    "$IMG" run >/dev/null
}

wait_ready() {
  for _ in $(seq 1 60); do
    podman exec "$1" dc-health >/dev/null 2>&1 && { echo "$1 ready"; return 0; }
    sleep 3
  done
  podman logs --tail 30 "$1"; return 1
}

secret_file() { [[ -s $STATE/$1 ]] || { genpw > "$STATE/$1"; chmod 600 "$STATE/$1"; }; }

up() {
  mkdir -p "$STATE"; chmod 700 "$STATE"
  podman network exists $NET || podman network create --internal --disable-dns --subnet $SUBNET $NET >/dev/null
  secret_file admin_password; secret_file join_password; secret_file breakglass_password
  for u in alice bob carol dave erin gina hank; do secret_file "user_$u"; done
  # hash once: a new salt on every `up` would make Ansible (correctly) change the password
  [[ -s $STATE/breakglass_hash ]] || python3 -c 'import crypt,sys; print(crypt.crypt(open(sys.argv[1]).read().strip(), crypt.mksalt(crypt.METHOD_SHA512)))' \
    "$STATE/breakglass_password" > "$STATE/breakglass_hash" 2>/dev/null
  podman secret exists samba_admin_password && podman secret rm samba_admin_password >/dev/null
  podman secret create samba_admin_password "$STATE/admin_password" >/dev/null

  if [[ ! -e $VOL/dc1/state/private/sam.ldb ]]; then
    log "provision DC1 (one-shot, explicit)"
    mkdir -p "$VOL/dc1/state" "$VOL/dc1/etc"
    podman run --rm --name dc1-provision --hostname dc1.$DOMAIN --network $NET --ip $DC1_IP \
      --cap-drop ALL --cap-add CHOWN,DAC_OVERRIDE,FOWNER,FSETID,SETGID,SETUID,SYS_ADMIN \
      --secret samba_admin_password \
      -e AD_REALM=$REALM -e AD_DOMAIN=$NETBIOS -e DC_HOST_IP=$DC1_IP -e DNS_FORWARDERS=$FORWARDER \
      -v "$VOL/dc1/state:/var/lib/samba:Z" -v "$VOL/dc1/etc:/etc/samba:Z" \
      "$IMG" provision > "$STATE/dc1-provision.log" 2>&1
  fi
  podman container exists dc1 || dc_run dc1 $DC1_IP dc1
  wait_ready dc1
  seed
  clients
}

seed() {
  log "seed POSIX identities and delegated join account"
  local A="podman exec -i dc1 adposix"
  $A range set --uid 200000-299999 --gid 200000-299999
  $A group ensure linux-users --description "Default POSIX primary group"
  for g in linux-login-all linux-login-production linux-admins-production linux-app-readers linux-app-writers; do
    $A group ensure $g
  done
  # nested into linux-login-all (B14: nested membership grants login)
  $A group ensure linux-login-nested --description "nested into linux-login-all (test)"
  for u in alice bob carol dave erin gina hank; do
    $A user ensure $u --given "${u^}" --surname Lab --password-stdin < "$STATE/user_$u"
  done
  $A member add linux-login-production alice bob carol
  $A member add linux-admins-production alice
  $A member add linux-app-writers bob
  $A member add linux-app-readers carol
  $A member add linux-login-all dave hank linux-login-nested
  $A member add linux-login-nested gina
  # erin: POSIX user with no login group -> must be denied everywhere
  # hank: in a login group but accountExpires in the past (B13) - 2020-01-01 as FILETIME
  local hdn hexp
  hdn=$(podman exec dc1 sh -c "ldbsearch -H /var/lib/samba/private/sam.ldb '(sAMAccountName=hank)' dn accountExpires 2>/dev/null")
  hexp=$(sed -n 's/^accountExpires: //p' <<<"$hdn")
  if [[ $hexp != 132223104000000000 ]]; then
    printf 'dn: %s\nchangetype: modify\nreplace: accountExpires\naccountExpires: 132223104000000000\n' "$(sed -n 's/^dn: //p' <<<"$hdn")" \
      | podman exec -i dc1 ldbmodify -H /var/lib/samba/private/sam.ldb >/dev/null && echo "changed"
  fi
  # Delegated join account limited to OU=Linux,OU=Computers
  local py
  py=$(cat <<'PY'
import sys, ldb
from samba.auth import system_session
from samba.param import LoadParm
from samba.samdb import SamDB
from samba.ndr import ndr_unpack
from samba.dcerpc import security
lp = LoadParm(); lp.load_default()
db = SamDB(url="/var/lib/samba/private/sam.ldb", session_info=system_session(), lp=lp)
base = str(db.domain_dn())
pw = sys.stdin.readline().strip()
for ou in ("OU=Computers," + base, "OU=Linux,OU=Computers," + base):
    if not db.search(base=base, expression="(distinguishedName=%s)" % ou, attrs=["dn"]):
        db.add({"dn": ou, "objectClass": "organizationalUnit"})
if not db.search(base=base, expression="(sAMAccountName=svc-linux-join)", attrs=["dn"]):
    db.newuser("svc-linux-join", pw, userou=None)
    db.setexpiry("(sAMAccountName=svc-linux-join)", 0, no_expiry_req=True)
sid = str(ndr_unpack(security.dom_sid, db.search(base=base, expression="(sAMAccountName=svc-linux-join)",
                                                  attrs=["objectSid"])[0]["objectSid"][0]))
COMPUTER = "bf967a86-0de6-11d0-a285-00aa003049e2"
ace = [f"(OA;CI;CCDC;{COMPUTER};;{sid})", f"(OA;CIIO;CCDCLCSWRPWPDTLOCRSDRCWDWO;;{COMPUTER};{sid})"]
ou = "OU=Linux,OU=Computers," + base
cur = db.search(base=ou, scope=ldb.SCOPE_BASE, attrs=["nTSecurityDescriptor"], controls=["sd_flags:1:4"])[0]
sddl = ndr_unpack(security.descriptor, cur["nTSecurityDescriptor"][0]).as_sddl(security.dom_sid(db.get_domain_sid()))
import re
aces = re.findall(r"\([^()]*\)", sddl[sddl.index("D:"):].split("S:")[0])
head = sddl[:sddl.index("D:")] + "D:" + re.match(r"D:([A-Z]*)", sddl[sddl.index("D:"):]).group(1)
want = list(dict.fromkeys(aces + ace))   # keep order, add missing, drop duplicates
if want != aces:
    new = head + "".join(want) + ("S:" + sddl.split("S:", 1)[1] if "S:" in sddl else "")
    m = ldb.Message(ldb.Dn(db, ou))
    m["nTSecurityDescriptor"] = ldb.MessageElement(
        __import__("samba.ndr", fromlist=["ndr_pack"]).ndr_pack(security.descriptor.from_sddl(new, security.dom_sid(db.get_domain_sid()))),
        ldb.FLAG_MOD_REPLACE, "nTSecurityDescriptor")
    db.modify(m, controls=["sd_flags:1:4"])
    print("join delegation set on", ou)
else:
    print("join delegation already present")
PY
)
  podman exec -i dc1 python3 -c "$py" < "$STATE/join_password"
}

client_run() { # name image ip
  podman container exists "$1" && return 0
  podman run -d --name "$1" --hostname "$1.$DOMAIN" --systemd=always \
    --cap-add AUDIT_WRITE,AUDIT_CONTROL \
    --network $NET --ip "$3" --dns $DC1_IP --dns $DC2_IP --dns-search $DOMAIN \
    "$2" >/dev/null
}

clients() {
  log "start Linux clients"
  client_run client1 localhost/adlab-client:rocky9 10.89.250.21
  client_run client2 localhost/adlab-client:debian13 10.89.250.22
  client_run client3 localhost/adlab-client:rocky9 10.89.250.23
  # Optional: also put the clients on a real test VLAN so they're reachable
  # over SSH from the LAN, e.g. LAB_LAN_PARENT=virbr0 LAB_LAN_SUBNET=10.0.11.0/24
  # LAB_LAN_GW=10.0.11.1 LAB_LAN_IPS="10.0.11.251 10.0.11.252 10.0.11.253"
  # (IPs must be outside the VLAN's DHCP pool). DCs stay internal-only.
  if [[ -n ${LAB_LAN_PARENT:-} ]]; then
    podman network exists lab-vlan11 || podman network create -d bridge --interface-name "$LAB_LAN_PARENT" \
      --opt mode=unmanaged --subnet "$LAB_LAN_SUBNET" --gateway "$LAB_LAN_GW" --disable-dns lab-vlan11 >/dev/null
    local ips=($LAB_LAN_IPS) i=0
    for c in client1 client2 client3; do
      podman inspect "$c" --format '{{range $k,$v := .NetworkSettings.Networks}}{{$k}} {{end}}' | grep -qw lab-vlan11 \
        || podman network connect --ip "${ips[$i]}" lab-vlan11 "$c"
      i=$((i+1))
    done
  fi
  sleep 3
}

dc2() {
  log "join DC2 (one-shot, explicit)"
  if [[ ! -e $VOL/dc2/state/private/sam.ldb ]]; then
    mkdir -p "$VOL/dc2/state" "$VOL/dc2/etc"
    podman run --rm --name dc2-join --hostname dc2.$DOMAIN --network $NET --ip $DC2_IP --dns $DC1_IP \
      --cap-drop ALL --cap-add CHOWN,DAC_OVERRIDE,FOWNER,FSETID,SETGID,SETUID,SYS_ADMIN \
      --secret samba_admin_password \
      -e AD_REALM=$REALM -e AD_DOMAIN=$NETBIOS -e DC_HOST_IP=$DC2_IP -e DNS_FORWARDERS=$FORWARDER \
      -e JOIN_SERVER=dc1.$DOMAIN \
      -v "$VOL/dc2/state:/var/lib/samba:Z" -v "$VOL/dc2/etc:/etc/samba:Z" \
      "$IMG" join > "$STATE/dc2-join.log" 2>&1
  fi
  mkdir -p "$VOL/dc2/backup"
  # DC2 runs from the production Quadlet template under systemd
  "$ROOT/.venv/bin/ansible-playbook" -i localhost, -c local "$HERE/render-quadlet.yml" \
    -e dc_name=dc2 -e dc_ip=$DC2_IP -e dc_host_ip=$DC2_IP -e "dc_image=$IMG" -e "dc_data_root=$VOL/dc2" >/dev/null
  systemctl daemon-reload
  systemctl start adlab-dc2.service
  wait_ready dc2
}

run_ansible() {
  cd "$ROOT/ansible"
  ANSIBLE_CONFIG=$ROOT/ansible/ansible.cfg "$ROOT/.venv/bin/ansible-playbook" -i inventories/lab/hosts.yml \
    "playbooks/${ADCTL_PLAYBOOK:-linux-clients.yml}" "$@"
}

down() {
  systemctl stop adlab-dc2.service 2>/dev/null || true
  rm -f /etc/containers/systemd/adlab-dc2.container /etc/containers/systemd/adlab.network
  systemctl daemon-reload
  podman rm -f client1 client2 client3 dc1 dc2 dc1-restore >/dev/null 2>&1 || true
  podman network rm $NET lab-vlan11 >/dev/null 2>&1 || true
  podman secret rm samba_admin_password >/dev/null 2>&1 || true
  [[ -n $VOL && $VOL == /var/lib/adlab/* ]] && rm -rf "${VOL:?}"
  rm -rf /var/lib/adlab/offhost   # lab "off-host" backup target
  rm -rf "${STATE:?}"
}

case "${1:-}" in
  up) up ;;
  seed) seed ;;
  clients) clients ;;
  dc2) dc2 ;;
  ansible) shift; run_ansible "$@" ;;
  down) down ;;
  *) echo "usage: $0 up|seed|clients|dc2|ansible|down" >&2; exit 2 ;;
esac
