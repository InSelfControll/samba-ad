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
#   OFFHOST_TARGET=backup@backup.example.com:/backups/samba-dc/   (rsync over ssh;
#                  empty = keep the encrypted bundle on this host only)
#   OFFHOST_SSH_KEY=/etc/samba-dc/backup_ed25519
#   OFFHOST_SSH_OPTS="-o UserKnownHostsFile=... -o StrictHostKeyChecking=yes"  (optional)
#   KEEP_LOCAL=7
#   CONFIG_PATHS="/etc/containers/systemd/samba-dc.container /etc/containers/systemd/samba-dc.network /etc/samba-dc/backup.env"
#
#   dc-backup.sh --lab     use the Podman lab (tests/lab) settings
#
# Exit codes: 0 ok; 78 (EX_CONFIG) no GPG_RECIPIENT configured; 1 otherwise.
# Every run writes <backup dir>/last-run.json (status, bundle, off-host result)
# which the adctl Backups page shows.
set -euo pipefail
umask 077

STATUS_FILE=""
RUN_STARTED=$(date -u +%FT%TZ)
json_str() { printf '%s' "$1" | sed 's/\\/\\\\/g; s/"/\\"/g' | tr -d '\n'; }
write_status() { # status bundle size offhost error
  [[ -n $STATUS_FILE ]] || return 0
  printf '{"started":"%s","finished":"%s","status":"%s","bundle":"%s","size_bytes":%s,"offhost":"%s","error":"%s"}\n' \
    "$RUN_STARTED" "$(date -u +%FT%TZ)" "$1" "$(json_str "$2")" "${3:-0}" "$(json_str "$4")" "$(json_str "$5")" > "$STATUS_FILE.tmp" \
    && mv "$STATUS_FILE.tmp" "$STATUS_FILE"
}
BUNDLE_NAME="" BUNDLE_SIZE=0 OFFHOST_RESULT="" FAILED_STEP=""
on_err() { write_status failed "$BUNDLE_NAME" "$BUNDLE_SIZE" "$OFFHOST_RESULT" "failed at: ${FAILED_STEP:-$BASH_COMMAND}"; }
trap on_err ERR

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
  STATUS_FILE=$OFFHOST_TARGET/last-run.json
  # lab DC has no /backup mount: write inside the state volume, then move
  INNER=/var/lib/samba/.backup-staging
else
  ENV_FILE=${BACKUP_ENV:-/etc/samba-dc/backup.env}
  # shellcheck source=/dev/null
  [[ -f $ENV_FILE ]] && . "$ENV_FILE"
  : "${CONTAINER:=samba-dc}" "${DATA_ROOT:=/srv/samba-dc}" "${KEEP_LOCAL:=7}" "${OFFHOST_TARGET:=}" "${OFFHOST_SSH_KEY:=}" "${OFFHOST_SSH_OPTS:=}"
  BACKUP_HOST_DIR=$DATA_ROOT/backup
  mkdir -p "$BACKUP_HOST_DIR"
  STATUS_FILE=$BACKUP_HOST_DIR/last-run.json
  if [[ -z ${GPG_RECIPIENT:-} ]]; then
    msg="backups are not configured: GPG_RECIPIENT is empty in $ENV_FILE. Open the adctl web admin -> Domain controllers -> Backups -> 'Set up backups' (generate a key or paste your public key), or set GPG_RECIPIENT/GNUPGHOME by hand. Nothing was done."
    printf '%s samba-dc-backup: ERROR: %s\n' "$(date -u +%FT%TZ)" "$msg" >&2
    trap - ERR; write_status failed "" 0 "" "$msg"
    exit 78
  fi
  export GNUPGHOME=${GNUPGHOME:-/etc/samba-dc/gnupg}
  if ! gpg --batch --list-keys "$GPG_RECIPIENT" >/dev/null 2>&1; then
    msg="backup key $GPG_RECIPIENT is not in the keyring $GNUPGHOME; re-import the public key (adctl -> Backups)."
    printf '%s samba-dc-backup: ERROR: %s\n' "$(date -u +%FT%TZ)" "$msg" >&2
    trap - ERR; write_status failed "" 0 "" "$msg"
    exit 78
  fi
  INNER=/backup/.staging
fi

log() { printf '%s samba-dc-backup: %s\n' "$(date -u +%FT%TZ)" "$*"; }
stamp=$(date -u +%Y%m%dT%H%M%SZ)
host=$(podman exec "$CONTAINER" hostname -s)

FAILED_STEP="samba-tool domain backup offline on $CONTAINER"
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
FAILED_STEP="encrypting the bundle to $GPG_RECIPIENT"
tar -C "$work" -cf - ad-backup.tar.bz2 deployment-info.txt config.tar \
  | gpg --batch --yes --trust-model always --encrypt --recipient "$GPG_RECIPIENT" --output "$bundle"
sha256sum "$bundle" | sed "s|$BACKUP_HOST_DIR/||" > "$bundle.sha256"
BUNDLE_NAME=$(basename "$bundle"); BUNDLE_SIZE=$(stat -c %s "$bundle")
log "encrypted bundle $BUNDLE_NAME ($(du -h "$bundle" | cut -f1))"

if [[ -z $OFFHOST_TARGET ]]; then
  OFFHOST_RESULT="local only (no off-host target configured)"
  log "WARNING: no OFFHOST_TARGET: the bundle stays on this host only ($BACKUP_HOST_DIR). Configure an off-host copy (adctl -> Backups)."
elif [[ $OFFHOST_TARGET == *:* ]]; then
  FAILED_STEP="rsync to $OFFHOST_TARGET"
  # shellcheck disable=SC2086
  rsync -a -e "ssh ${OFFHOST_SSH_KEY:+-i $OFFHOST_SSH_KEY} -o BatchMode=yes $OFFHOST_SSH_OPTS" "$bundle" "$bundle.sha256" "$OFFHOST_TARGET"
  OFFHOST_RESULT="copied to $OFFHOST_TARGET"
  log "copied off-host to $OFFHOST_TARGET"
else
  FAILED_STEP="copy to $OFFHOST_TARGET"
  cp "$bundle" "$bundle.sha256" "$OFFHOST_TARGET"
  (cd "$OFFHOST_TARGET" && sha256sum -c "$(basename "$bundle").sha256" >/dev/null)
  OFFHOST_RESULT="copied to $OFFHOST_TARGET"
  log "copied off-host to $OFFHOST_TARGET"
fi

# local retention
ls -1t "$BACKUP_HOST_DIR"/samba-dc-*.tar.gpg | tail -n +"$((KEEP_LOCAL + 1))" | while read -r old; do
  rm -f "$old" "$old.sha256"; log "pruned $(basename "$old")"
done
trap - ERR
write_status ok "$BUNDLE_NAME" "$BUNDLE_SIZE" "$OFFHOST_RESULT" ""
log "done"
