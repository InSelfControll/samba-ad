#!/bin/bash
# Load the pinned DC image into containerd on both nodes and make it resolvable BY DIGEST
# (no registry in this pilot). `ctr images import` only creates the tag reference; the CRI
# resolves `name@sha256:…` only if such a reference exists, so it is added with `ctr images tag`.
set -euo pipefail
. "$(dirname "$0")/env.sh"; . "$REPO/image/versions.env"
tar=$PILOT_DIR/images/samba-ad-dc-$IMAGE_TAG.oci.tar
[[ -s $tar ]] || podman save --format oci-archive -o "$tar" "$IMAGE_NAME:$IMAGE_TAG"
digest=$(skopeo inspect --format '{{.Digest}}' "oci-archive:$tar")
for n in $N1 $N2; do
  vscp -q "$tar" root@$n:/root/
  vssh root@$n "ctr -n k8s.io images import /root/$(basename "$tar") >/dev/null
    ctr -n k8s.io images ls -q | grep -qx '$IMAGE_NAME@$digest' || ctr -n k8s.io images tag $IMAGE_NAME:$IMAGE_TAG $IMAGE_NAME@$digest >/dev/null
    crictl inspecti $IMAGE_NAME@$digest >/dev/null && echo \"\$(hostname): $IMAGE_NAME@$digest present\""
done
echo "$IMAGE_NAME@$digest" > "$PILOT_DIR/tmp/image-ref"
