#!/bin/bash
# Isolated restore test: decrypt the newest off-host backup bundle and restore
# it as a NEW DC on a separate --internal network that cannot reach the lab
# DCs or clients (a restored DC must never talk to the production domain).
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd); ROOT=$(cd "$HERE/.." && pwd)
STATE=$HERE/lab/state
# shellcheck source=/dev/null
. "$ROOT/image/versions.env"
IMG=$IMAGE_NAME:$IMAGE_TAG
NET=adrestore; IP=10.89.251.10; NAME=dcr
VOL=/var/lib/adlab/restore
export GNUPGHOME=$STATE/gnupg

cleanup() { podman rm -f $NAME >/dev/null 2>&1 || true; podman network rm $NET >/dev/null 2>&1 || true; rm -rf "${VOL:?}"; }
trap cleanup EXIT
cleanup; mkdir -p "$VOL/state" "$VOL/etc" "$VOL/in"

bundle=$(ls -1t /var/lib/adlab/offhost/samba-dc-*.tar.gpg | head -1)
echo "bundle: $(basename "$bundle")"
(cd "$(dirname "$bundle")" && sha256sum -c "$(basename "$bundle").sha256")
gpg --batch --quiet --decrypt "$bundle" | tar -C "$VOL/in" -xf -
ls "$VOL/in"; cat "$VOL/in/deployment-info.txt"

podman network create --internal --disable-dns --subnet 10.89.251.0/24 $NET >/dev/null
echo "isolated network: $(podman network inspect $NET --format '{{.Internal}} {{range .Subnets}}{{.Subnet}}{{end}}')"

podman run --rm --name dcr-restore --hostname $NAME.ad.example.com --network $NET --ip $IP \
  --cap-drop ALL --cap-add CHOWN,DAC_OVERRIDE,FOWNER,FSETID,SETGID,SETUID,SYS_ADMIN \
  -e BACKUP_FILE=/restore/ad-backup.tar.bz2 -e NEW_SERVER_NAME=DCR -e DC_HOST_IP=$IP \
  -v "$VOL/in:/restore:ro,Z" -v "$VOL/state:/var/lib/samba:Z" -v "$VOL/etc:/etc/samba:Z" \
  "$IMG" restore 2>&1 | tail -3

podman run -d --name $NAME --hostname $NAME.ad.example.com --network $NET --ip $IP --dns $IP \
  --cap-drop ALL --cap-add CHOWN,DAC_OVERRIDE,FOWNER,FSETID,KILL,SETGID,SETUID,SETPCAP,NET_BIND_SERVICE,SYS_CHROOT,SYS_ADMIN \
  -v "$VOL/state:/var/lib/samba:Z" -v "$VOL/etc:/etc/samba:Z" "$IMG" run >/dev/null
for _ in $(seq 1 60); do podman exec $NAME dc-health >/dev/null 2>&1 && break; sleep 3; done
podman exec $NAME dc-health

src_sid=$(podman exec dc1 sh -c "samba-tool domain info 127.0.0.1 >/dev/null; ldbsearch -H /var/lib/samba/private/sam.ldb -s base -b DC=ad,DC=example,DC=com objectSid 2>/dev/null | awk '/^objectSid/{print \$2}'")
dst_sid=$(podman exec $NAME sh -c "ldbsearch -H /var/lib/samba/private/sam.ldb -s base -b DC=ad,DC=example,DC=com objectSid 2>/dev/null | awk '/^objectSid/{print \$2}'")
echo "domain SID source=$src_sid restored=$dst_sid"
[[ -n $src_sid && $src_sid == "$dst_sid" ]]

podman exec $NAME adposix show alice | grep -E '"(uidNumber|gidNumber)"'
podman exec $NAME adposix audit | tail -1
podman exec $NAME sh -c 'samba-tool fsmo show | cut -d, -f1-2' | sed 's/^/fsmo: /'
# Kerberos login against the restored KDC (password via stdin, not argv)
podman exec -i $NAME sh -c 'kinit alice@AD.EXAMPLE.COM >/dev/null && klist | grep -i "krbtgt/AD.EXAMPLE.COM" && echo KINIT-OK' < "$STATE/user_alice"
podman exec $NAME sh -c "host -t SRV _ldap._tcp.ad.example.com 127.0.0.1 | tail -1"
echo "isolation: dcr -> dc1 (10.89.250.10) reachable? $(podman exec $NAME sh -c 'timeout 3 bash -c "</dev/tcp/10.89.250.10/389" 2>/dev/null && echo YES || echo no')"
echo RESTORE-OK
