#!/bin/bash
# Build the adnix-client system on the PC (unprivileged user mc) from the repo's nixos/
# tree and activate it on the VM: nixos-rebuild <action> --target-host root@VM.
# The controller's SSH key is used through agent forwarding; no key is stored on the PC.
#   nix-deploy.sh [switch|test|dry-activate]
set -euo pipefail
. "$(dirname "$0")/../../tests/k8s-pilot/env.sh"
action=${1:-switch}
PC="ssh -A -i /root/.ssh/id_rsa -o IdentitiesOnly=yes mc@10.0.11.23"
eval "$(ssh-agent -s)" >/dev/null; trap 'ssh-agent -k >/dev/null' EXIT
ssh-add -q /root/.ssh/id_rsa
tar -C "$REPO" -cf - nixos ansible/roles/sssd_client/files/ad-access-filter.py | $PC 'rm -rf ~/adnix-pilot/nixos ~/adnix-pilot/ansible && tar -C ~/adnix-pilot -xf -'
$PC "cd ~/adnix-pilot && NIX_SSHOPTS='-o StrictHostKeyChecking=accept-new -o UserKnownHostsFile=~/adnix-pilot/known_hosts' \
  nixos-rebuild $action --no-reexec -I nixos-config=\$HOME/adnix-pilot/nixos/pilot/configuration.nix --target-host root@$NX 2>&1"
