#!/bin/bash
# Regenerate the golden files that admin/adctl/tests/render_matches_ansible.rs
# compares against: the SAME templates rendered by ansible.builtin.template
# with the vars in tests/fixtures/vars.json. Needs the repo's .venv.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../../.." && pwd)
OUT=$HERE/fixtures
TMP=$(mktemp -d); trap 'rm -rf "$TMP"' EXIT
cat > "$TMP/render.yml" <<'YML'
- hosts: localhost
  gather_facts: false
  connection: local
  vars_files: ["{{ vars_file }}"]
  tasks:
    - ansible.builtin.template:
        src: "{{ item.src }}"
        dest: "{{ out }}/{{ item.dest }}"
      loop:
        - {src: "{{ root }}/podman/quadlet/samba-dc.network.j2", dest: samba-dc.network}
        - {src: "{{ root }}/podman/quadlet/samba-dc.container.j2", dest: samba-dc.container}
        - {src: "{{ root }}/podman/quadlet/samba-dc-backup.service.j2", dest: samba-dc-backup.service}
        - {src: "{{ root }}/podman/quadlet/samba-dc-backup.timer.j2", dest: samba-dc-backup.timer}
        - {src: "{{ root }}/ansible/roles/samba_dc_podman/templates/dc.env.j2", dest: dc.env}
        - {src: "{{ root }}/ansible/roles/samba_dc_podman/templates/backup.env.j2", dest: backup.env}
YML
for case in provision-macvlan join-bridge; do
  mkdir -p "$OUT/$case" "$TMP/$case"
  ANSIBLE_LOCALHOST_WARNING=false ANSIBLE_INVENTORY_UNPARSED_WARNING=false \
  "$ROOT/.venv/bin/ansible-playbook" -i localhost, "$TMP/render.yml" \
    -e "vars_file=$OUT/$case/vars.json" -e "out=$TMP/$case" -e "root=$ROOT" >/dev/null
  for f in samba-dc.network samba-dc.container samba-dc-backup.service samba-dc-backup.timer dc.env backup.env; do
    cp "$TMP/$case/$f" "$OUT/$case/$f.expected"
  done
  echo "regenerated $OUT/$case"
done
