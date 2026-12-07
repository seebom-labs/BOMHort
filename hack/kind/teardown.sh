#!/usr/bin/env bash
# Delete the local Kind cluster created by `make kind-up`, with everything in
# it (ClickHouse data included). Other Kind clusters are left alone.
#
# Usage:
#   make kind-down          (or: hack/kind/teardown.sh)
#
# If the git-ignored local/teardown.sh exists, it runs instead.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck source=hack/lib.sh
source "$ROOT/hack/lib.sh"
cd "$ROOT"

if [ -x local/teardown.sh ]; then
  info "Using local/teardown.sh"
  exec ./local/teardown.sh "$@"
fi

CLUSTER=bomhort

clusters="$(kind get clusters 2>/dev/null || true)"
if grep -qx "$CLUSTER" <<<"$clusters"; then
  kind delete cluster --name "$CLUSTER"
  echo "✅ Kind cluster '$CLUSTER' deleted."
else
  info "No Kind cluster '$CLUSTER', nothing to do"
fi
