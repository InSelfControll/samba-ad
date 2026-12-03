#!/bin/bash
# One-way SYSVOL synchronisation from the PDC emulator to the other DCs.
#
# Samba (4.22) does not implement DFS-R/FRS SYSVOL replication. GPOs are
# edited on the PDC emulator only (GPMC targets it by default) and pushed to
# peers by this script; NT ACLs are then rebuilt on each peer from AD with
# `samba-tool ntacl sysvolreset`, so idmap differences between DCs don't matter.
#
#   sysvol-sync.sh                 production: SOURCE local container, PEERS via ssh
#   sysvol-sync.sh --lab           lab: dc1 -> dc2 on this host
#
# /etc/samba-dc/sysvol-sync.env:
#   SOURCE_CONTAINER=samba-dc
#   PEERS="root@dc2-host.example.com"       # each runs a container named samba-dc
#   PEER_CONTAINER=samba-dc
#   SSH_KEY=/etc/samba-dc/sysvol_ed25519
# The peer's root login shell must be bash (the remote command is quoted with
# printf %q).
set -euo pipefail
if [[ ${1:-} == --lab ]]; then
  SOURCE_CONTAINER=dc1 PEERS=local:dc2 PEER_CONTAINER=dc2 SSH_KEY=""
else
  # shellcheck source=/dev/null
  . /etc/samba-dc/sysvol-sync.env
fi
log() { printf '%s sysvol-sync: %s\n' "$(date -u +%FT%TZ)" "$*"; }

# Only the PDC emulator is a valid source.
pdc=$(podman exec "$SOURCE_CONTAINER" sh -c 'samba-tool fsmo show 2>/dev/null | awk -F"CN=" "/PdcEmulationMasterRole/{print \$3}" | cut -d, -f1')
me=$(podman exec "$SOURCE_CONTAINER" hostname -s | tr a-z A-Z)
[[ ${pdc^^} == "$me" ]] || { log "ERROR: $me is not the PDC emulator ($pdc); refusing to push SYSVOL"; exit 1; }

peer_exec() { # peer cmd...
  local peer=$1; shift
  if [[ $peer == local:* ]]; then podman exec -i "${peer#local:}" "$@"
  else
    # ssh joins its arguments with spaces and the peer's login shell re-parses
    # them, so the multi-line `sh -c` script below would fall apart (only
    # `sh -c set` would run in the container and the rest on the peer HOST).
    # Re-quote every word for the remote bash with printf %q.
    local remote; remote=$(printf '%q ' podman exec -i "$PEER_CONTAINER" "$@")
    ssh -i "$SSH_KEY" -o BatchMode=yes "$peer" "$remote"
  fi
}

for peer in $PEERS; do
  log "push SYSVOL $me -> $peer"
  podman exec "$SOURCE_CONTAINER" tar -C /var/lib/samba -cf - sysvol \
    | peer_exec "$peer" sh -c 'set -e; rm -rf /var/lib/samba/.sysvol.new; mkdir /var/lib/samba/.sysvol.new
        tar -C /var/lib/samba/.sysvol.new -xf - --no-same-owner
        rm -rf /var/lib/samba/.sysvol.old
        mv /var/lib/samba/sysvol /var/lib/samba/.sysvol.old
        mv /var/lib/samba/.sysvol.new/sysvol /var/lib/samba/sysvol
        rm -rf /var/lib/samba/.sysvol.old /var/lib/samba/.sysvol.new
        samba-tool ntacl sysvolreset
        samba-tool ntacl sysvolcheck'
  log "peer $peer: ACLs reset and verified"
done
