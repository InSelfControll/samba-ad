#!/bin/bash
# Entrypoint of the adctl container (runs as uid 65532). Does for the state
# volume what `adctl install` does for /var/lib/adctl on a host, then serves:
#  * the Ansible roles/playbooks/filters from the image replace the copy in the
#    repository on every start (same as the installer);
#  * the inventory is created ONCE from the seed (ConfigMap mounted at
#    /etc/adctl/seed: hosts.yml, domain.yml; optional access_policy.yml,
#    login_messages.yml) and then belongs to the administrators and adctl-server;
#    domain.yml is regenerated from the seed on every start (it is derived
#    configuration, like the installer's);
#  * the repository is a git checkout (adctl-server commits policy/inventory changes).
set -euo pipefail
: "${ADCTL_REPO_ROOT:=/var/lib/adctl/repo}" "${ADCTL_STATE_DIR:=/var/lib/adctl/state}"
: "${ADCTL_INVENTORY:=ansible/inventories/k8s}" "${ADCTL_SEED_DIR:=/etc/adctl/seed}"
: "${HOME:=/var/lib/adctl/home}" "${ADCTL_DOMAIN:=localhost}"
DIST=/opt/adctl/ansible-dist
log() { printf 'adctl-entrypoint: %s\n' "$*"; }

umask 027
mkdir -p "$ADCTL_REPO_ROOT/ansible" "$ADCTL_STATE_DIR" "$HOME"
chmod 700 "$ADCTL_STATE_DIR"
for d in roles playbooks filter_plugins; do
  rm -rf "$ADCTL_REPO_ROOT/ansible/$d"
  cp -a "$DIST/$d" "$ADCTL_REPO_ROOT/ansible/$d"
done
sed "s#^inventory = .*#inventory = ${ADCTL_INVENTORY#ansible/}/hosts.yml#" "$DIST/ansible.cfg" > "$ADCTL_REPO_ROOT/ansible/ansible.cfg"

inv=$ADCTL_REPO_ROOT/$ADCTL_INVENTORY; gv=$inv/group_vars/all
mkdir -p "$gv"
[[ -s $ADCTL_SEED_DIR/hosts.yml && -s $ADCTL_SEED_DIR/domain.yml ]] \
  || { log "ERROR: seed $ADCTL_SEED_DIR needs hosts.yml and domain.yml (ConfigMap adctl-seed)"; exit 78; }
if [[ ! -e $inv/hosts.yml ]]; then cp "$ADCTL_SEED_DIR/hosts.yml" "$inv/hosts.yml"; log "inventory created from the seed"; fi
cp "$ADCTL_SEED_DIR/domain.yml" "$gv/domain.yml"
for f in access_policy.yml login_messages.yml; do
  if [[ ! -e $gv/$f ]]; then
    if [[ -s $ADCTL_SEED_DIR/$f ]]; then cp "$ADCTL_SEED_DIR/$f" "$gv/$f"; else cp "$DIST/inventories/example/group_vars/all/$f" "$gv/$f"; fi
    log "$f created"
  fi
done

cd "$ADCTL_REPO_ROOT"
[[ -d .git ]] || { git init -q; log "git init"; }
printf '__pycache__/\n*.retry\n' > .gitignore
git add -A
if ! git diff --cached --quiet; then
  git -c user.name=adctl -c "user.email=adctl@$ADCTL_DOMAIN" commit -q -m "adctl (kubernetes): ansible tree and inventory"
  log "git commit"
fi
log "serving (repo $ADCTL_REPO_ROOT, inventory $ADCTL_INVENTORY, state $ADCTL_STATE_DIR)"
exec /usr/local/bin/adctl serve
