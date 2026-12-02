#!/bin/bash
# Build the DC image from the pins in versions.env.
set -euo pipefail
cd "$(dirname "$0")"
# shellcheck source=/dev/null
. ./versions.env
podman build \
  --pull=missing \
  --build-arg BASE_IMAGE="$BASE_IMAGE" --build-arg BASE_DIGEST="$BASE_DIGEST" \
  --build-arg SAMBA_VERSION="$SAMBA_VERSION" --build-arg CHRONY_VERSION="$CHRONY_VERSION" \
  --build-arg KRB5_VERSION="$KRB5_VERSION" \
  --label org.opencontainers.image.base.name="$BASE_IMAGE" \
  --label org.opencontainers.image.base.digest="$BASE_DIGEST" \
  --label org.opencontainers.image.version="$IMAGE_TAG" \
  -t "$IMAGE_NAME:$IMAGE_TAG" -f Containerfile .
podman image inspect "$IMAGE_NAME:$IMAGE_TAG" --format 'built {{.Id}}'
