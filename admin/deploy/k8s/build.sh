#!/bin/bash
# Build the adctl container image (admin/deploy/k8s/Containerfile) with podman.
#   admin/deploy/k8s/build.sh            -> localhost/adctl:<version>-r<N>  (+ digest in tmp/adctl-image-ref)
# Needs admin/target/release/adctl (cargo build --release -p adctl). The build
# context is assembled in admin/target/k8s-context so that the multi-GB target/
# directory is never sent to the builder. Base image: the DC image's pinned Debian.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd); REPO=$(cd "$HERE/../../.." && pwd)
. "$REPO/image/versions.env"
REV=${ADCTL_IMAGE_REV:-r1}
VERSION=$(grep -m1 '^version' "$REPO/admin/Cargo.toml" | sed 's/.*"\(.*\)"/\1/')
NAME=${ADCTL_IMAGE_NAME:-localhost/adctl}; TAG=$VERSION-$REV
BIN=$REPO/admin/target/release/adctl
[[ -x $BIN ]] || { echo "$BIN missing: cargo build --release -p adctl first" >&2; exit 1; }
ctx=$REPO/admin/target/k8s-context
rm -rf "${ctx:?}"; mkdir -p "$ctx"
cp "$BIN" "$ctx/adctl"
cp "$HERE"/{Containerfile,requirements.txt,entrypoint.sh,adctl-ansible} "$ctx/"
cp "$REPO/admin/deploy/askpass-file" "$ctx/askpass-file"
mkdir -p "$ctx/ansible"
cp -a "$REPO"/ansible/{roles,playbooks,filter_plugins,ansible.cfg} "$ctx/ansible/"
mkdir -p "$ctx/ansible/inventories"; cp -a "$REPO/ansible/inventories/example" "$ctx/ansible/inventories/"
find "$ctx" -name __pycache__ -type d -prune -exec rm -rf {} +
podman build --pull=never -f "$ctx/Containerfile" \
  --build-arg BASE_IMAGE="$BASE_IMAGE" --build-arg BASE_DIGEST="$BASE_DIGEST" \
  -t "$NAME:$TAG" "$ctx"
podman image inspect --format 'built {{.Id}} size {{.Size}}' "$NAME:$TAG"
echo "$NAME:$TAG"
