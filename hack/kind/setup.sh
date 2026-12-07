#!/usr/bin/env bash
# Create the local Kind cluster and deploy BOMHort into it.
#
# Usage:
#   make kind-up            (or: hack/kind/setup.sh)
#
# Steps, each skipped if already done, so it is safe to re-run:
#   1. create the Kind cluster "bomhort" from examples/kind/kind-config.yaml
#      (UI on localhost:8090, API on localhost:8080)
#   2. install the Altinity ClickHouse operator, pinned to a release
#   3. `make kind-deploy`: build the images, load them into Kind and
#      `helm upgrade --install` the chart with examples/kind/values-kind.yaml
#
# Optional, git-ignored overrides (see examples/kind/README.md):
#   local/setup.sh         if present, it runs instead of this script
#   local/secrets.env      ClickHouse password, GitHub token, S3 credentials
#   local/values-local.yaml used instead of examples/kind/values-kind.yaml
#
# Environment:
#   CH_OPERATOR_VERSION    Altinity ClickHouse operator release (default below)
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck source=hack/lib.sh
source "$ROOT/hack/lib.sh"
cd "$ROOT"

if [ -x local/setup.sh ]; then
  info "Using local/setup.sh"
  exec ./local/setup.sh "$@"
fi

CLUSTER=bomhort
CONTEXT="kind-$CLUSTER"
CH_OPERATOR_VERSION="${CH_OPERATOR_VERSION:-0.27.4}"
CH_OPERATOR_BUNDLE="https://raw.githubusercontent.com/Altinity/clickhouse-operator/release-${CH_OPERATOR_VERSION}/deploy/operator/clickhouse-operator-install-bundle.yaml"

for tool in docker kind kubectl helm; do
  command -v "$tool" >/dev/null 2>&1 || die "$tool not found. See examples/kind/README.md#prerequisites"
done

clusters="$(kind get clusters 2>/dev/null || true)"
if grep -qx "$CLUSTER" <<<"$clusters"; then
  info "Kind cluster '$CLUSTER' already exists"
else
  info "Creating Kind cluster '$CLUSTER'"
  kind create cluster --name "$CLUSTER" --config examples/kind/kind-config.yaml
fi

info "Installing ClickHouse operator $CH_OPERATOR_VERSION"
kubectl --context "$CONTEXT" apply -f "$CH_OPERATOR_BUNDLE"
kubectl --context "$CONTEXT" -n kube-system rollout status deployment/clickhouse-operator --timeout=300s

info "Building images and deploying the chart"
"${MAKE:-make}" kind-deploy

echo ""
echo "✅ BOMHort is starting in Kind. ClickHouse takes a minute or two."
echo "   Pods: kubectl --context $CONTEXT get pods -n bomhort -w"
echo "   UI:   http://localhost:8090"
echo "   API:  http://localhost:8080/healthz"
