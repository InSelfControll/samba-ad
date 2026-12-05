#!/bin/bash
# Load the adctl image (admin/deploy/k8s/build.sh) into containerd on both nodes and
# make it resolvable BY DIGEST, exactly like 20-load-image.sh does for the DC image
# (no registry in this pilot: ctr import creates the tag, ctr tag adds the digest ref).
set -euo pipefail
. "$(dirname "$0")/env.sh"
IMG=${1:-localhost/adctl:0.1.0-r1}
name=${IMG%:*}; tag=${IMG##*:}
tar=$PILOT_DIR/images/adctl-$tag.oci.tar
rm -f "$tar"; podman save --format oci-archive -o "$tar" "$IMG"
digest=$(skopeo inspect --format '{{.Digest}}' "oci-archive:$tar")
for n in $N1 $N2; do
  vscp -q "$tar" root@$n:/root/
  vssh root@$n "ctr -n k8s.io images import /root/$(basename "$tar") >/dev/null
    ctr -n k8s.io images ls -q | grep -qx '$name@$digest' || ctr -n k8s.io images tag $name:$tag $name@$digest >/dev/null
    crictl inspecti $name@$digest >/dev/null && echo \"\$(hostname): $name@$digest present\""
done
echo "$name@$digest" > "$PILOT_DIR/tmp/adctl-image-ref"
echo "$name@$digest"
