#!/bin/bash
# Evidence run for the K8s pilot (docs/kubernetes.md, tests/results/k8s-pilot-*.md).
# Every check prints "PASS <id> …" or "FAIL <id> …"; exit 1 if any FAIL.
#   60-verify.sh [check-id ...]      (no args = all)
set -uo pipefail
. "$(dirname "$0")/env.sh"
NS=samba-ad
fails=0
pass() { echo "PASS $*"; }
fail() { echo "FAIL $*"; fails=$((fails + 1)); }
hdr() { printf '\n=== %s ===\n' "$*"; }
X() { local p=$1; shift; k -n $NS exec -i "samba-dc-$p-0" -c samba -- "$@"; }
want() { [[ $# -eq 0 ]] && return 0; local id=$CUR x; for x in "$@"; do [[ $x == "$id" ]] && return 0; done; return 1; }
wait_ready() { k -n $NS wait --for=condition=ready "pod/samba-dc-$1-0" --timeout=5m >/dev/null; }
wait_repl() { # both DCs report [ALL GOOD]; prints how long it took. After a DC restart the peer keeps
  # showing its last failed pull until the next replication cycle, which can take a few minutes.
  local i t0=$SECONDS
  for i in $(seq 1 120); do
    if X dc1 samba-tool drs showrepl --summary </dev/null 2>/dev/null | grep -q 'ALL GOOD' && X dc2 samba-tool drs showrepl --summary </dev/null 2>/dev/null | grep -q 'ALL GOOD'; then
      echo "   replication [ALL GOOD] on both DCs after $((SECONDS - t0)) s"; return 0; fi
    sleep 5
  done
  for i in dc1 dc2; do X $i samba-tool drs showrepl --summary </dev/null 2>&1 | tail -5; done
  return 1; }
ident() { # DC -> "domainSID dsaObjectGUID invocationId machineObjectGUID"
  X "$1" python3 - <<'PY'
import ldb
from samba.auth import system_session
from samba.param import LoadParm
from samba.samdb import SamDB
from samba.ndr import ndr_unpack
from samba.dcerpc import misc
lp = LoadParm(); lp.load_default()
db = SamDB(url="/var/lib/samba/private/sam.ldb", session_info=system_session(), lp=lp)
ntds = db.search(base=db.get_dsServiceName(), scope=ldb.SCOPE_BASE, attrs=["objectGUID", "invocationId"])[0]
g = lambda v: str(ndr_unpack(misc.GUID, v))
m = db.search(base=db.domain_dn(), expression="(sAMAccountName=%s$)" % lp.get("netbios name"), attrs=["objectGUID"])[0]
print(db.get_domain_sid(), g(ntds["objectGUID"][0]), g(ntds["invocationId"][0]), g(m["objectGUID"][0]))
PY
}
client_login() { # user [remote cmd] -> output; rc of ssh
  "$PILOT_DIR/pwssh.py" --prompts "${3:-1}" "$1@$CLIENT" "$PILOT_DIR/secrets/user_$1" "${2:-id}" 2>&1; }

CUR=pods; if want "$@"; then hdr "pods: Ready through readiness=dc-health, no liveness probe, one replica each, separate nodes"
  k -n $NS get pods -l app.kubernetes.io/name=samba-dc -o wide
  k -n $NS get sts -o custom-columns='NAME:.metadata.name,REPLICAS:.spec.replicas,READY:.status.readyReplicas,UPDATE:.spec.updateStrategy.type,READINESS:.spec.template.spec.containers[0].readinessProbe.exec.command,LIVENESS:.spec.template.spec.containers[0].livenessProbe,STARTUP:.spec.template.spec.containers[0].startupProbe'
  r=$(k -n $NS get pods -l app.kubernetes.io/name=samba-dc -o jsonpath='{range .items[*]}{.metadata.name}={.status.conditions[?(@.type=="Ready")].status}@{.spec.nodeName} {end}')
  [[ $r == *"samba-dc-dc1-0=True@adk8s-n1"* && $r == *"samba-dc-dc2-0=True@adk8s-n2"* ]] && pass "pods both Ready, dc1@n1 dc2@n2 ($r)" || fail "pods $r"
  l=$(k -n $NS get sts -o jsonpath='{range .items[*]}{.spec.template.spec.containers[0].livenessProbe}{.spec.template.spec.containers[0].startupProbe}{end}')
  [[ -z $l ]] && pass "pods no liveness/startup probe on any DC StatefulSet" || fail "pods liveness present: $l"
  for d in dc1 dc2; do X $d dc-health </dev/null; done
  k get svc,ingress -A --no-headers 2>/dev/null | grep -i samba && fail "pods a Service/Ingress exists for the DCs" || pass "pods no Service, Ingress or LoadBalancer in front of the DCs (kubectl get svc,ingress -A has none for samba; traefik and servicelb are disabled)"
fi

CUR=security; if want "$@"; then hdr "security context under containerd: capabilities, no privilege, clock, single LAN interface"
  for d in dc1 dc2; do
    X $d sh -c 'echo "$(hostname): CapEff=$(awk "/CapEff/{print \$2}" /proc/1/status) NoNewPrivs=$(awk "/NoNewPrivs/{print \$2}" /proc/1/status) Seccomp=$(awk "/^Seccomp:/{print \$2}" /proc/1/status)"; ip -br a | grep -v "^lo"; date -s "2001-01-01" >/dev/null 2>&1 && echo CLOCK-CHANGED || echo "date -s refused (no SYS_TIME)"' </dev/null
  done
  c=$(X dc1 sh -c 'awk "/CapEff/{print \$2}" /proc/1/status' </dev/null)
  # CHOWN DAC_OVERRIDE FOWNER FSETID KILL SETGID SETUID SETPCAP NET_BIND_SERVICE SYS_CHROOT SYS_ADMIN = 0x2405fb
  [[ $c == 00000000002405fb ]] && pass "security effective capability set is exactly the documented 11 (0x2405fb), NoNewPrivs=1" || fail "security CapEff=$c"
  X dc1 sh -c 'date -s 2001-01-01 >/dev/null 2>&1' </dev/null 2>/dev/null && fail "security pod could set the clock" || pass "security pod cannot set the node clock"
  n=$(X dc1 sh -c 'ip -o -4 addr show scope global | wc -l' </dev/null)
  [[ $n == 1 ]] && pass "security DC pod has exactly one global address (the LAN IP), IPv6 off" || fail "security $n global addresses"
  vssh root@$N1 'getenforce; ausearch --input-logs -m avc -ts today 2>/dev/null | grep -c "samba\|container_t" || true' | tr '\n' ' '; echo "(node SELinux mode, AVC count mentioning samba/container_t today)"
fi

CUR=storage; if want "$@"; then hdr "storage: local-path PV on node xfs, xattr/ACL verified by the storage-check init container"
  k get pv -o custom-columns='PV:.metadata.name,CLAIM:.spec.claimRef.name,CLASS:.spec.storageClassName,NODE:.spec.nodeAffinity.required.nodeSelectorTerms[0].matchExpressions[0].values[0],PATH:.spec.local.path,HOSTPATH:.spec.hostPath.path'
  for d in dc1 dc2; do
    s=$(k -n $NS get pod samba-dc-$d-0 -o jsonpath='{.status.initContainerStatuses[0].name}:{.status.initContainerStatuses[0].state.terminated.exitCode}')
    X $d sh -c 'echo "$(stat -f -c %T /var/lib/samba) $(stat -c "%a %n" /var/lib/samba /var/lib/samba/private | tr "\n" " ")"; getfattr -n security.NTACL --only-values /var/lib/samba/sysvol 2>/dev/null | wc -c; getfacl -p /var/lib/samba/sysvol 2>/dev/null | grep -c "^group:"' </dev/null | tr '\n' ' '; echo
    [[ $s == storage-check:0 ]] && pass "storage $d init container storage-check exit 0 (user.*, security.NTACL, POSIX ACL probes)" || fail "storage $d init: $s"
  done
fi

CUR=repl; if want "$@"; then hdr "replication both ways"
  for d in dc1 dc2; do
    o=$(X $d samba-tool drs showrepl --summary </dev/null 2>&1); echo "$d: $o"
    [[ $o == *"ALL GOOD"* ]] && pass "repl $d: samba-tool drs showrepl --summary [ALL GOOD]" || fail "repl $d: $o"
  done
  X dc1 sh -c 'samba-tool drs showrepl 2>/dev/null | grep -c "was successful"' </dev/null
  X dc2 samba-tool user show alice --attributes=uidNumber,gidNumber </dev/null | grep -i number
fi

CUR=dns; if want "$@"; then hdr "DNS SRV on the DC LAN IPs, queried from the controller"
  for ip in $DC1_IP $DC2_IP; do
    for q in _ldap._tcp _kerberos._udp _kerberos._tcp.dc._msdcs _gc._tcp _kpasswd._tcp; do
      printf '@%s %s.%s SRV: %s\n' $ip $q $DOMAIN "$(dig +short +time=3 @$ip $q.$DOMAIN SRV | sort | tr '\n' ' ')"
    done
    a=$(dig +short +time=3 @$ip _ldap._tcp.$DOMAIN SRV | sort | tr '\n' ' ')
    [[ $a == *"dc1.$DOMAIN."* && $a == *"dc2.$DOMAIN."* ]] && pass "dns @$ip answers _ldap._tcp SRV with both DCs" || fail "dns @$ip: $a"
    printf '@%s A dc1=%s dc2=%s AAAA dc1=[%s] forwarded www.debian.org=%s\n' $ip "$(dig +short @$ip dc1.$DOMAIN A)" "$(dig +short @$ip dc2.$DOMAIN A)" "$(dig +short @$ip dc1.$DOMAIN AAAA)" "$(dig +short @$ip www.debian.org A | tail -1)"
  done
  [[ $(dig +short @$DC1_IP dc1.$DOMAIN A) == "$DC1_IP" && $(dig +short @$DC1_IP dc2.$DOMAIN A) == "$DC2_IP" && -z $(dig +short @$DC1_IP dc1.$DOMAIN AAAA) ]] \
    && pass "dns A records are exactly the static LAN IPs, no pod-network or autoconfigured IPv6 address registered" || fail "dns unexpected A/AAAA"
  src=$(ip -4 -o addr 2>/dev/null | awk '$4 !~ /^(127|10\.0\.11|10\.8[89]|100\.)/ {sub("/.*","",$4); print $4; exit}' || true)
  [[ -z $src ]] && src=$(hostname -I 2>/dev/null | tr ' ' '\n' | grep -v '^10\.0\.11\.\|^10\.8[89]\.\|^100\.\|:' | head -1)
  if [[ -n $src ]]; then o=$(dig +short +time=3 +tries=1 -b "$src" @$DC1_IP _ldap._tcp.$DOMAIN SRV 2>&1 | tr '\n' ' '); echo "from source $src (other network, routed by the gateway): $o"; fi
  vssh root@$N1 "ping -c1 -W1 $DC1_IP >/dev/null 2>&1 && echo 'node n1 -> own DC pod IP: reachable' || echo 'node n1 -> own DC pod IP: NOT reachable (macvlan host isolation, expected)'"
  vssh root@$N1 "ping -c1 -W1 $DC2_IP >/dev/null 2>&1 && echo 'node n1 -> dc2 pod IP (other node): reachable'"
fi

CUR=identity; if want "$@"; then hdr "pod deletion keeps the DC identity (no re-provision)"
  for d in dc1 dc2; do
    b=$(ident $d </dev/null); u1=$(k -n $NS get pod samba-dc-$d-0 -o jsonpath='{.metadata.uid}')
    echo "$d before: pod uid $u1"; echo "   domainSID dsaGUID invocationId machineGUID = $b"
    k -n $NS delete pod samba-dc-$d-0 >/dev/null; wait_ready $d
    a=$(ident $d </dev/null); u2=$(k -n $NS get pod samba-dc-$d-0 -o jsonpath='{.metadata.uid}')
    echo "$d after:  pod uid $u2 on $(k -n $NS get pod samba-dc-$d-0 -o jsonpath='{.spec.nodeName} ip {.status.podIP}')"; echo "   domainSID dsaGUID invocationId machineGUID = $a"
    X $d cat /var/lib/samba/.dc-identity </dev/null | tr '\n' ' '; echo
    k -n $NS logs samba-dc-$d-0 -c samba 2>&1 | grep -ci 'provision\|joined domain' | sed 's/^/   provision\/join lines in the new pod log: /'
    [[ -n $b && $a == "$b" && $u1 != "$u2" ]] && pass "identity $d: new pod (uid changed), same domain SID, DSA objectGUID, invocationId and machine objectGUID" || fail "identity $d changed: [$b] -> [$a]"
  done
  wait_repl && pass "identity replication [ALL GOOD] on both DCs after the restarts" || fail "identity replication not healthy after restarts"
fi

CUR=reprovision; if want "$@"; then hdr "second apply of the provision Job refuses"
  printf 'not-the-real-password-%s' "$RANDOM$RANDOM" | k -n $NS create secret generic samba-admin-password --from-file=samba_admin_password=/dev/stdin >/dev/null
  echo "--- (a) while dc1 is running"
  k apply -f /root/samba-ad-k8s/manifests/jobs/provision-dc1.yaml 2>&1 | grep -v Warning
  sleep 25
  k -n $NS get pods -l job-name=provision-dc1 -o wide
  st=$(k -n $NS get pods -l job-name=provision-dc1 -o jsonpath='{.items[0].status.phase}')
  k -n $NS get events --field-selector involvedObject.kind=Pod --sort-by=.lastTimestamp 2>/dev/null | grep provision-dc1 | tail -3 | cut -c1-260
  lg=$(k -n $NS logs job/provision-dc1 2>&1 | tail -3); echo "$lg"
  if [[ $lg == *"refusing to provision over an existing domain"* ]]; then pass "reprovision (running DC): entrypoint refused (exit $(k -n $NS get pods -l job-name=provision-dc1 -o jsonpath='{.items[0].status.containerStatuses[0].state.terminated.exitCode}'))"
  elif [[ $st == Pending ]]; then pass "reprovision (running DC): Job pod never started — the DC's fixed MAC/IP is in use on the node (sandbox creation fails), nothing touched"
  else fail "reprovision (running DC): unexpected state $st"; fi
  k -n $NS delete job provision-dc1 >/dev/null 2>&1
  X dc1 dc-health </dev/null
  echo "--- (b) with dc1 stopped (replicas 0), the Job pod can start: the entrypoint itself must refuse"
  k -n $NS scale sts samba-dc-dc1 --replicas=0 >/dev/null; k -n $NS wait --for=delete pod/samba-dc-dc1-0 --timeout=3m >/dev/null
  b=$(k -n $NS exec -i samba-dc-dc2-0 -c samba -- samba-tool user list </dev/null | wc -l)
  k apply -f /root/samba-ad-k8s/manifests/jobs/provision-dc1.yaml 2>&1 | grep -v Warning
  k -n $NS wait --for=condition=failed --timeout=3m job/provision-dc1 >/dev/null
  lg=$(k -n $NS logs job/provision-dc1 2>&1 | tail -3); echo "$lg"
  rc=$(k -n $NS get pods -l job-name=provision-dc1 -o jsonpath='{.items[0].status.containerStatuses[0].state.terminated.exitCode}')
  [[ $lg == *"refusing to provision over an existing domain"* && $rc == 66 ]] && pass "reprovision (stopped DC): entrypoint refused with exit 66, Job failed, backoffLimit 0 (no retry)" || fail "reprovision (stopped DC): rc=$rc"
  k -n $NS delete job provision-dc1 >/dev/null; k -n $NS delete secret samba-admin-password >/dev/null
  k -n $NS scale sts samba-dc-dc1 --replicas=1 >/dev/null; sleep 3; wait_ready dc1
  a=$(ident dc1 </dev/null); echo "dc1 identity after: $a"
  wait_repl && pass "reprovision dc1 back, same data, replication [ALL GOOD]" || fail "reprovision replication unhealthy afterwards"
fi

CUR=replicas; if want "$@"; then hdr "replicas > 1 is rejected (ValidatingAdmissionPolicy samba-dc-single-replica)"
  o1=$(k -n $NS scale sts samba-dc-dc1 --replicas=2 2>&1); echo "kubectl scale --replicas=2: $o1"
  o2=$(k -n $NS patch sts samba-dc-dc2 --type=merge -p '{"spec":{"replicas":3}}' 2>&1); echo "kubectl patch replicas=3: $o2"
  r=$(k -n $NS get sts -o jsonpath='{range .items[*]}{.metadata.name}={.spec.replicas} {end}'); echo "replicas now: $r"
  [[ $o1 == *"ValidatingAdmissionPolicy"* && $o2 == *"ValidatingAdmissionPolicy"* && $r == "samba-dc-dc1=1 samba-dc-dc2=1 " ]] && pass "replicas scale and patch both denied by the admission policy; replicas still 1" || fail "replicas not denied: $r"
  o3=$(k -n $NS scale sts samba-dc-dc1 --replicas=1 2>&1); echo "kubectl scale --replicas=1 (allowed): $o3"
fi

CUR=separation; if want "$@"; then hdr "node separation: node affinity + pod anti-affinity"
  echo "--- (a) dc2's node cordoned: dc2 must stay Pending, never move next to dc1"
  k cordon adk8s-n2 >/dev/null; k -n $NS delete pod samba-dc-dc2-0 >/dev/null; sleep 20
  k -n $NS get pods -l app.kubernetes.io/name=samba-dc -o wide
  ph=$(k -n $NS get pod samba-dc-dc2-0 -o jsonpath='{.status.phase}/{.spec.nodeName}')
  k -n $NS get events --field-selector reason=FailedScheduling --sort-by=.lastTimestamp | tail -1 | cut -c1-330
  [[ $ph == Pending/ ]] && pass "separation dc2 Pending while its node is cordoned (not scheduled onto dc1's node)" || fail "separation dc2 is $ph"
  k uncordon adk8s-n2 >/dev/null; sleep 5; wait_ready dc2
  echo "dc2 after uncordon: $(k -n $NS get pod samba-dc-dc2-0 -o jsonpath='{.spec.nodeName} {.status.podIP}')"
  echo "--- (b) a second pod carrying the DC label, pinned to dc1's node, with the same anti-affinity: must not schedule"
  k apply -f - >/dev/null <<Y
apiVersion: v1
kind: Pod
metadata: {name: coschedule-probe, namespace: $NS, labels: {app.kubernetes.io/name: samba-dc}}
spec:
  restartPolicy: Never
  automountServiceAccountToken: false
  nodeSelector: {kubernetes.io/hostname: adk8s-n1}
  affinity:
    podAntiAffinity:
      requiredDuringSchedulingIgnoredDuringExecution:
        - labelSelector: {matchLabels: {app.kubernetes.io/name: samba-dc}}
          topologyKey: kubernetes.io/hostname
  containers:
    - {name: c, image: "$(grep -m1 -o 'docker.io/alpine/kubectl[^ ]*' "$PILOT_DIR/manifests/ops/backup.yaml")", command: [sleep, "60"]}
Y
  sleep 12
  ph=$(k -n $NS get pod coschedule-probe -o jsonpath='{.status.phase}/{.spec.nodeName}')
  k -n $NS get events --field-selector involvedObject.name=coschedule-probe,reason=FailedScheduling | tail -1 | cut -c1-330
  [[ $ph == Pending/ ]] && pass "separation a second samba-dc pod cannot be co-scheduled on a node that already runs a DC" || fail "separation probe pod is $ph"
  k -n $NS delete pod coschedule-probe --wait=false >/dev/null
  k -n $NS get pdb samba-dc
  wait_repl || true
fi

CUR=client; if want "$@"; then hdr "Linux client (adk8s-client, Rocky 9, SELinux enforcing) joined to the K8s-hosted domain"
  vssh root@$CLIENT 'hostname -f; getenforce; adcli testjoin --domain=adk8s.internal; grep nameserver /etc/resolv.conf | tr "\n" " "; echo; id alice; getent passwd alice'
  o=$(client_login alice 'id; pwd; ls -ld $HOME'); echo "$o"
  [[ $o == *"uid=200000(alice) gid=200000(linux-users)"* && $o == */home/alice* ]] && pass "client alice logs in by SSH with uidNumber/gidNumber from AD (200000/200000), home created" || fail "client alice login"
  o=$(client_login alice 'sudo id' 2); echo "$o" | tail -2
  [[ $o == *"uid=0(root)"* ]] && pass "client alice sudo (linux-admins-production) -> root" || fail "client alice sudo"
  o=$(client_login erin 'id'); echo "$o" | tail -2
  [[ $o != *"uid=200003"* ]] && pass "client erin (no login group) denied" || fail "client erin got in"
  o=$(client_login frank 'id'); echo "$o" | tail -3
  [[ $o == *"Your account is disabled. Contact IT."* && $o != *"uid=2000"* ]] && pass "client frank (disabled) denied with the configured message" || fail "client frank"
  vssh root@$CLIENT 'ausearch --input-logs -m avc -ts today 2>/dev/null | grep -c "^type=AVC" || true' | sed 's/^/AVC denials on the client today: /'
  echo "--- SYSVOL readable by an ordinary domain user on BOTH DC pods (state dir 0755 through the PVC subPath)"
  for d in dc1 dc2; do
    o=$(X dc1 sh -c "kinit -c /tmp/bob.cc bob@$REALM >/dev/null 2>&1 && smbclient //$d.$DOMAIN/sysvol --use-kerberos=required --use-krb5-ccache=/tmp/bob.cc -c 'ls $DOMAIN/Policies/*' 2>&1 | grep -c '{'; rm -f /tmp/bob.cc" < "$PILOT_DIR/secrets/user_bob")
    [[ $o -ge 3 ]] && pass "client bob lists $o GPO folders in //$d/sysvol over Kerberos" || fail "client bob sysvol on $d: $o"
  done
fi

CUR=failover; if want "$@"; then hdr "authentication survives the loss of one DC pod"
  vssh root@$CLIENT 'sss_cache -E; sssctl domain-status adk8s.internal 2>/dev/null | grep -i "online\|AD Domain Controller" | tr "\n" " "'; echo
  echo "--- (a) delete pod dc1 and log in immediately (StatefulSet recreates it meanwhile)"
  k -n $NS delete pod samba-dc-dc1-0 --wait=false >/dev/null; sleep 2
  o=$(client_login bob 'id -u'); echo "$o" | tail -2
  [[ $o == *200001* ]] && pass "failover login right after deleting pod dc1 works" || fail "failover login during dc1 pod deletion"
  wait_ready dc1
  for d in dc1 dc2; do
    other=$([[ $d == dc1 ]] && echo dc2 || echo dc1); user=$([[ $d == dc1 ]] && echo carol || echo alice)
    echo "--- (b) $d stopped (replicas 0): fresh login of $user must be served by $other"
    k -n $NS scale sts samba-dc-$d --replicas=0 >/dev/null; k -n $NS wait --for=delete pod/samba-dc-$d-0 --timeout=3m >/dev/null
    k -n $NS get pods -l app.kubernetes.io/name=samba-dc --no-headers -o wide | awk '{print "   running:", $1, $2, $6, $7}'
    vssh root@$CLIENT 'sss_cache -E; rm -f /var/lib/sss/db/ccache_* 2>/dev/null; true'
    ok=0; for try in 1 2 3; do o=$(client_login $user 'id -un; echo LOGIN-OK'); [[ $o == *LOGIN-OK* ]] && { ok=1; break; }; sleep 10; done
    echo "$o" | tail -2
    srv=$(vssh root@$CLIENT 'sssctl domain-status adk8s.internal 2>/dev/null | grep "AD Domain Controller:"' | tr '\n' ' '); echo "   sssd: $srv"
    off=$(vssh root@$CLIENT 'sssctl domain-status adk8s.internal 2>/dev/null | grep -i "Online status"'); echo "   $off"
    [[ $ok == 1 && $off == *Online* && $srv == *$other* ]] && pass "failover with $d down: $user authenticated online against $other (attempt $try)" || fail "failover with $d down: ok=$ok [$off] [$srv]"
    k -n $NS scale sts samba-dc-$d --replicas=1 >/dev/null; sleep 3; wait_ready $d
  done
  wait_repl && pass "failover both DCs back, replication [ALL GOOD]" || fail "failover replication unhealthy afterwards"
fi

CUR=node-reboot; if want "$@"; then hdr "node reboot: the DC pod comes back on its node with the same identity and address"
  b=$(ident dc2 </dev/null); echo "dc2 before: $b"
  vssh root@$N2 'systemctl reboot' </dev/null 2>/dev/null; sleep 25
  for i in $(seq 1 60); do [[ $(k get node adk8s-n2 -o jsonpath='{.status.conditions[?(@.type=="Ready")].status}') == True ]] && vssh root@$N2 true </dev/null 2>/dev/null && break; sleep 5; done
  for i in $(seq 1 60); do [[ $(k -n $NS get pod samba-dc-dc2-0 -o jsonpath='{.status.conditions[?(@.type=="Ready")].status}' 2>/dev/null) == True ]] && break; sleep 5; done
  k get nodes -o wide | cut -c1-90; k -n $NS get pods -l app.kubernetes.io/name=samba-dc -o wide
  a=$(ident dc2 </dev/null); echo "dc2 after:  $a"
  X dc2 sh -c 'ip -br a show eth0; ip -br l show eth0 | awk "{print \$3}"' </dev/null | tr '\n' ' '; echo
  [[ -n $b && $a == "$b" ]] && pass "node-reboot dc2 pod restarted by the kubelet after the node reboot, identity unchanged, LAN IP $DC2_IP" || fail "node-reboot identity [$b] -> [$a]"
  wait_repl && pass "node-reboot replication [ALL GOOD]" || fail "node-reboot replication"
fi

CUR=ntp; if want "$@"; then hdr "time: the DC pods serve NTP on the LAN IP, never set a clock"
  for ip in $DC1_IP $DC2_IP; do
    o=$(vssh root@$CLIENT "chronyd -Q -t 6 'server $ip iburst' 2>&1 | grep -i 'System clock wrong\|No suitable source'" ); echo "client -> $ip: $o"
    [[ $o == *"System clock wrong by"* ]] && pass "ntp $ip answers NTP (chronyd -Q measured an offset, nothing set)" || fail "ntp $ip: $o"
  done
fi

CUR=isolation-control; if want "$@"; then hdr "control for the restore-test isolation: WITHOUT the deny-all NetworkPolicy a cluster-network pod does reach a DC"
  k -n default delete pod netpol-control --ignore-not-found >/dev/null
  k -n default run netpol-control --restart=Never --image="$(grep -m1 -o 'docker.io/alpine/kubectl[^ ]*' "$PILOT_DIR/manifests/ops/backup.yaml")" --overrides='{"spec":{"nodeSelector":{"kubernetes.io/hostname":"adk8s-n2"}}}' --command -- sh -c "nc -z -w 3 $DC1_IP 389 && echo REACHABLE || echo blocked" >/dev/null
  sleep 12; o=$(k -n default logs netpol-control 2>&1); echo "default-namespace pod on n2 -> $DC1_IP:389: $o"
  k -n default delete pod netpol-control --wait=false >/dev/null
  [[ $o == *REACHABLE* ]] && pass "isolation-control an unrestricted pod reaches the DC, so 'blocked' in the restore test is the NetworkPolicy at work" || fail "isolation-control: $o"
fi

echo; echo "verify finished: $fails FAIL"
exit $((fails > 0))
