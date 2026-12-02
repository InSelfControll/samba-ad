#!/bin/bash
# Samba AD backup: samba-tool domain backup offline (Samba-supported, lock-
# consistent while the DC runs) + deployment config, encrypted to a PUBLIC key
# (the private key is never on the DC host), copied off-host, local retention.
#
# Installed as /usr/local/sbin/samba-dc-backup; configured by
# /etc/samba-dc/backup.env:
#   CONTAINER=samba-dc
#   DATA_ROOT=/srv/samba-dc
#   GPG_RECIPIENT=<fingerprint of the backup public key>
#   GNUPGHOME=/etc/samba-dc/gnupg          (holds only the public key)
#   OFFHOST_TARGET=backup@backup.example.com:/backups/samba-dc/   (rsync over ssh)
#   OFFHOST_SSH_KEY=/etc/samba-dc/backup_ed25519
#   KEEP_LOCAL=7
#   CONFIG_PATHS="/etc/containers/systemd/samba-dc.container /etc/containers/systemd/samba-dc.network /etc/samba-dc/backup.env"
#
#   dc-backup.sh --lab     use the Podman lab (tests/lab) settings
set -euo pipefail
umask 077

if [[ ${1:-} == --lab ]]; then
  ROOT=$(cd "$(dirname "$0")/.." && pwd)
  CONTAINER=dc1 DATA_ROOT=/var/lib/adlab/lab/dc1 KEEP_LOCAL=3
  export GNUPGHOME=$ROOT/tests/lab/state/gnupg
  OFFHOST_TARGET=/var/lib/adlab/offhost/ OFFHOST_SSH_KEY=""
  CONFIG_PATHS="$ROOT/tests/lab/lab.sh $ROOT/image/versions.env"
  if [[ ! -d $GNUPGHOME ]]; then
    mkdir -p "$GNUPGHOME"; chmod 700 "$GNUPGHOME"
    gpg --batch --passphrase '' --quick-gen-key "lab-backup@ad.example.com" ed25519 default never 2>/dev/null
    gpg --batch --passphrase '' --quick-add-key "$(gpg --list-keys --with-colons lab-backup@ad.example.com | awk -F: '/^fpr/{print $10; exit}')" cv25519 encr never 2>/dev/null
  fi
  GPG_RECIPIENT=$(gpg --list-keys --with-colons lab-backup@ad.example.com | awk -F: '/^fpr/{print $10; exit}')
  BACKUP_HOST_DIR=$DATA_ROOT/backup
  mkdir -p "$BACKUP_HOST_DIR" "$OFFHOST_TARGET"
  # lab DC has no /backup mount: write inside the state volume, then move
  INNER=/var/lib/samba/.backup-staging
else
  # shellcheck source=/dev/null
  [[ -f /etc/samba-dc/backup.env ]] && . /etc/samba-dc/backup.env
  : "${CONTAINER:=samba-dc}" "${DATA_ROOT:=/srv/samba-dc}" "${KEEP_LOCAL:=7}"
  : "${GPG_RECIPIENT:?GPG_RECIPIENT not set}" "${OFFHOST_TARGET:?OFFHOST_TARGET not set}"
  BACKUP_HOST_DIR=$DATA_ROOT/backup
  INNER=/backup/.staging
fi

log() { printf '%s samba-dc-backup: %s\n' "$(date -u +%FT%TZ)" "$*"; }
stamp=$(date -u +%Y%m%dT%H%M%SZ)
host=$(podman exec "$CONTAINER" hostname -s)

log "samba-tool domain backup offline on $CONTAINER ($host)"
podman exec "$CONTAINER" sh -c "rm -rf $INNER && mkdir -p $INNER && samba-tool domain backup offline --targetdir=$INNER >/dev/null"
work=$(mktemp -d "$BACKUP_HOST_DIR/.work.XXXX")
trap 'rm -rf "$work"' EXIT
podman exec "$CONTAINER" sh -c "cat $INNER/samba-backup-*.tar.bz2" > "$work/ad-backup.tar.bz2"
podman exec "$CONTAINER" rm -rf "$INNER"
[[ -s $work/ad-backup.tar.bz2 ]] || { log "ERROR: empty AD backup"; exit 1; }

# deployment metadata: image reference/digest + config files (no plaintext secrets)
{
  echo "host=$host"; echo "created=$stamp"
  podman inspect "$CONTAINER" --format 'image={{.ImageName}} image_id={{.Image}}'
  podman exec "$CONTAINER" samba -V
} > "$work/deployment-info.txt"
# shellcheck disable=SC2086
tar -C / -cf "$work/config.tar" $(for p in ${CONFIG_PATHS:-}; do [[ -e $p ]] && echo "${p#/}"; done) 2>/dev/null || true

bundle=$BACKUP_HOST_DIR/samba-dc-$host-$stamp.tar.gpg
tar -C "$work" -cf - ad-backup.tar.bz2 deployment-info.txt config.tar \
  | gpg --batch --yes --trust-model always --encrypt --recipient "$GPG_RECIPIENT" --output "$bundle"
sha256sum "$bundle" | sed "s|$BACKUP_HOST_DIR/||" > "$bundle.sha256"
log "encrypted bundle $(basename "$bundle") ($(du -h "$bundle" | cut -f1))"

if [[ $OFFHOST_TARGET == *:* ]]; then
  rsync -a -e "ssh -i ${OFFHOST_SSH_KEY} -o BatchMode=yes" "$bundle" "$bundle.sha256" "$OFFHOST_TARGET"
else
  cp "$bundle" "$bundle.sha256" "$OFFHOST_TARGET"
  (cd "$OFFHOST_TARGET" && sha256sum -c "$(basename "$bundle").sha256" >/dev/null)
fi
log "copied off-host to $OFFHOST_TARGET"

# local retention
ls -1t "$BACKUP_HOST_DIR"/samba-dc-*.tar.gpg | tail -n +"$((KEEP_LOCAL + 1))" | while read -r old; do
  rm -f "$old" "$old.sha256"; log "pruned $(basename "$old")"
done
log "done"
