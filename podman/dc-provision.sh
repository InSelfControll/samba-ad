#!/bin/bash
# Explicit first-time creation of a DC on a Podman host (never done by the
# Quadlet). Installed as /usr/local/sbin/samba-dc-provision by the
# samba_dc_podman role, which also writes /etc/samba-dc/dc.env.
#
#   samba-dc-provision provision   # FIRST DC of a NEW domain
#   samba-dc-provision join        # additional DC (DC must be able to reach JOIN_SERVER)
#   samba-dc-provision restore FILE NEWNAME   # disaster recovery from a backup
#
# The administrator password is read from the terminal (or stdin), stored only
# as a transient Podman secret for the one-shot container, then deleted.
set -euo pipefail
# shellcheck source=/dev/null
. /etc/samba-dc/dc.env   # AD_REALM AD_DOMAIN DC_FQDN DC_HOST_IP DNS_FORWARDERS DATA_ROOT DC_IMAGE [JOIN_SERVER]
mode=${1:?usage: samba-dc-provision provision|join|restore}
SECRET=samba_admin_password_$$

[[ ! -e $DATA_ROOT/state/private/sam.ldb && ! -e $DATA_ROOT/etc/smb.conf ]] || {
  echo "refusing: $DATA_ROOT already holds a DC (never re-provision an existing domain)" >&2; exit 66; }
systemctl is-active --quiet samba-dc.service && { echo "samba-dc.service is running; stop it first" >&2; exit 1; }
systemctl start samba-dc-network.service   # Quadlet-generated macvlan network

extra=()
case $mode in
  provision|join)
    if [[ -t 0 ]]; then
      read -rsp "Administrator password ($mode): " pw; echo
      read -rsp "Repeat: " pw2; echo
      [[ $pw == "$pw2" ]] || { echo "passwords differ" >&2; exit 1; }
    else
      IFS= read -r pw
    fi
    printf '%s' "$pw" | podman secret create "$SECRET" - >/dev/null; unset pw pw2
    trap 'podman secret rm "$SECRET" >/dev/null 2>&1 || true' EXIT
    extra+=(--secret "$SECRET,target=samba_admin_password")
    [[ $mode == join ]] && extra+=(-e "JOIN_SERVER=${JOIN_SERVER:?JOIN_SERVER not set in dc.env}" -e "JOIN_USER=${JOIN_USER:-Administrator}")
    ;;
  restore)
    file=${2:?backup file}; name=${3:?new server name}
    extra+=(-v "$(realpath "$file"):/restore/ad-backup.tar.bz2:ro,Z" -e BACKUP_FILE=/restore/ad-backup.tar.bz2 -e "NEW_SERVER_NAME=$name")
    ;;
  *) echo "unknown mode $mode" >&2; exit 2 ;;
esac

podman run --rm --name samba-dc-$mode --hostname "$DC_FQDN" \
  --network samba-dc-lan --ip "$DC_HOST_IP" ${DC_RESOLVERS:+$(for r in $DC_RESOLVERS; do printf -- '--dns %s ' "$r"; done)} \
  --cap-drop ALL --cap-add CHOWN,DAC_OVERRIDE,FOWNER,FSETID,SETGID,SETUID,SYS_ADMIN --security-opt no-new-privileges \
  -e "AD_REALM=$AD_REALM" -e "AD_DOMAIN=$AD_DOMAIN" -e "DC_HOST_IP=$DC_HOST_IP" -e "DNS_FORWARDERS=$DNS_FORWARDERS" \
  ${AD_SITE:+-e AD_SITE=$AD_SITE} "${extra[@]}" \
  -v "$DATA_ROOT/state:/var/lib/samba:Z" -v "$DATA_ROOT/etc:/etc/samba:Z" \
  "$DC_IMAGE" "$mode"

echo "$mode finished. Start the DC with: systemctl start samba-dc.service"
