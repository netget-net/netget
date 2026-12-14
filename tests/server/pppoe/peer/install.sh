#!/bin/sh
# Build the third-party PPPoE peer image the pppoe real-peer tests run:
#   tests/server/pppoe/peer/install.sh
# Needs docker (or podman behind the docker CLI) and network access for Alpine's packages.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
docker build --load -t netget-pppoe-peer:1 "$here"
