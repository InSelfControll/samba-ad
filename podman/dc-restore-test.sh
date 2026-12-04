#!/bin/bash
# Isolated restore check of an encrypted samba-dc backup bundle, for hosts set
# up by `adctl install` (installed as /usr/local/sbin/samba-dc-restore-test).
#
#   samba-dc-restore-test <bundle.tar.gpg> <private-key.asc> [--keep]
#   (env: RESTORE_IMAGE=<image> and RESTORE_DOMAIN=<dns domain> when no samba-dc
#    container runs on this host, e.g. on a separate restore-test host)
#
# The private key's passphrase is read from the terminal (or from stdin when
# there is no terminal); nothing secret goes into argv. The key is imported
# into a temporary keyring on tmpfs that is removed at the end. The bundle is
# restored as a NEW DC (server name DCR) on an --internal Podman network with
# no route anywhere, checked, and destroyed (unless --keep).
#
# Run it on a host that is NOT a production DC host if you can; never attach
# the restored DC to the production network.
set -euo pipefail
umask 077

bundle=${1:?usage: samba-dc-restore-test <bundle.tar.gpg> <private-key.asc> [--keep]}
keyfile=${2:?usage: samba-dc-restore-test <bundle.tar.gpg> <private-key.asc> [--keep]}
keep=${3:-}
ENV_FILE=${BACKUP_ENV:-/etc/samba-dc/backup.env}
# shellcheck source=/dev/null
[[ -f $ENV_FILE ]] && . "$ENV_FILE"
: "${CONTAINER:=samba-dc}"
NET=${RESTORE_NET:-samba-dc-restore} IP=${RESTORE_IP:-10.89.251.10} NAME=${RESTORE_NAME:-dcr}
VOL=$(mktemp -d /var/tmp/samba-dc-restore.XXXX)
TMPHOME=$(mktemp -d /dev/shm/restore-gpg.XXXX)
export GNUPGHOME=$TMPHOME

log() { printf '%s restore-test: %s\n' "$(date -u +%FT%TZ)" "$*"; }
cleanup() {
  gpgconf --kill gpg-agent >/dev/null 2>&1 || true
  rm -rf "${TMPHOME:?}"
  if [[ $keep != --keep ]]; then
    podman rm -f "$NAME" >/dev/null 2>&1 || true
    podman network rm "$NET" >/dev/null 2>&1 || true
    rm -rf "${VOL:?}"
  else
    log "kept: container $NAME on network $NET, volumes under $VOL"
  fi
}
trap cleanup EXIT

[[ -s $bundle ]] || { echo "bundle $bundle missing"; exit 1; }
[[ -s $keyfile ]] || { echo "private key $keyfile missing"; exit 1; }
image=$(podman inspect "$CONTAINER" --format '{{.ImageName}}' 2>/dev/null || true)
[[ -n $image ]] || image=${RESTORE_IMAGE:?set RESTORE_IMAGE=<samba-ad-dc image> (no running $CONTAINER to read it from)}
realm_lc=${RESTORE_DOMAIN:-$(podman exec "$CONTAINER" sh -c 'samba-tool testparm --parameter-name=realm 2>/dev/null' 2>/dev/null | tr 'A-Z' 'a-z' || true)}

log "bundle: $bundle"
(cd "$(dirname "$bundle")" && sha256sum -c "$(basename "$bundle").sha256")

log "importing the private key into a temporary keyring ($TMPHOME)"
if [[ -t 0 ]]; then
  read -r -s -p "Passphrase of the backup private key: " PASS; echo
else
  IFS= read -r PASS
fi
printf '%s\n' "$PASS" | gpg --batch --quiet --pinentry-mode loopback --passphrase-fd 0 --import "$keyfile"
mkdir -p "$VOL/state" "$VOL/etc" "$VOL/in"
log "decrypting"
printf '%s\n' "$PASS" | gpg --batch --quiet --pinentry-mode loopback --passphrase-fd 0 --decrypt "$bundle" | tar -C "$VOL/in" -xf -
unset PASS
ls "$VOL/in"; cat "$VOL/in/deployment-info.txt"
[[ -s $VOL/in/ad-backup.tar.bz2 ]] || { echo "ad-backup.tar.bz2 missing in the bundle"; exit 1; }

podman network rm "$NET" >/dev/null 2>&1 || true
podman network create --internal --disable-dns --subnet "${IP%.*}.0/24" "$NET" >/dev/null
log "isolated network: $(podman network inspect "$NET" --format '{{.Internal}} {{range .Subnets}}{{.Subnet}}{{end}}')"

hostname=$NAME.${realm_lc:-restore.invalid}
podman run --rm --name "$NAME-restore" --hostname "$hostname" --network "$NET" --ip "$IP" \
  --cap-drop ALL --cap-add CHOWN,DAC_OVERRIDE,FOWNER,FSETID,SETGID,SETUID,SYS_ADMIN \
  -e BACKUP_FILE=/restore/ad-backup.tar.bz2 -e NEW_SERVER_NAME="${NAME^^}" -e DC_HOST_IP="$IP" \
  -v "$VOL/in:/restore:ro,Z" -v "$VOL/state:/var/lib/samba:Z" -v "$VOL/etc:/etc/samba:Z" \
  "$image" restore 2>&1 | tail -3

podman rm -f "$NAME" >/dev/null 2>&1 || true
podman run -d --name "$NAME" --hostname "$hostname" --network "$NET" --ip "$IP" --dns "$IP" \
  --cap-drop ALL --cap-add CHOWN,DAC_OVERRIDE,FOWNER,FSETID,KILL,SETGID,SETUID,SETPCAP,NET_BIND_SERVICE,SYS_CHROOT,SYS_ADMIN \
  -v "$VOL/state:/var/lib/samba:Z" -v "$VOL/etc:/etc/samba:Z" "$image" run >/dev/null
for _ in $(seq 1 60); do podman exec "$NAME" dc-health >/dev/null 2>&1 && break; sleep 3; done
podman exec "$NAME" dc-health

base=$(podman exec "$NAME" sh -c 'ldbsearch -H /var/lib/samba/private/sam.ldb -s base -b "" defaultNamingContext 2>/dev/null | awk "/^defaultNamingContext/{print \$2}"')
dst_sid=$(podman exec "$NAME" sh -c "ldbsearch -H /var/lib/samba/private/sam.ldb -s base -b '$base' objectSid 2>/dev/null | awk '/^objectSid/{print \$2}'")
src_sid=$(podman exec "$CONTAINER" sh -c "ldbsearch -H /var/lib/samba/private/sam.ldb -s base -b '$base' objectSid 2>/dev/null | awk '/^objectSid/{print \$2}'" 2>/dev/null || true)
log "domain SID restored=$dst_sid source=${src_sid:-n/a}"
if [[ -n $src_sid && $src_sid != "$dst_sid" ]]; then echo "SID MISMATCH"; exit 1; fi
podman exec "$NAME" samba-tool domain info "$IP" | sed 's/^/  /'
podman exec "$NAME" sh -c 'samba-tool fsmo show | cut -d, -f1-2' | sed 's/^/  fsmo: /'
podman exec "$NAME" adposix audit | tail -1
podman exec "$NAME" sh -c "host -t SRV _ldap._tcp.${realm_lc} 127.0.0.1 | tail -1" || true
users=$(podman exec "$NAME" sh -c 'samba-tool user list | wc -l')
log "users in the restored directory: $users"
dc_ip=$(podman exec "$CONTAINER" sh -c 'hostname -i' 2>/dev/null | awk '{print $1}' || true)
if [[ -n $dc_ip ]]; then
  log "isolation: $NAME -> production DC $dc_ip:389 reachable? $(podman exec "$NAME" sh -c "timeout 3 bash -c '</dev/tcp/$dc_ip/389' 2>/dev/null && echo YES || echo no")"
fi
echo RESTORE-OK
