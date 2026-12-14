#!/usr/bin/env bash
# Deploy the agent and the MCP server into minikube, with workload identity.
#
#   bash deployment/k8s/in-cluster/deploy-minikube.sh
#   kubectl -n k8s-investigator port-forward svc/k8s-investigator-agent 8080:80
#   # then open http://localhost:8080/dev-ui/ or POST to /run_sse
#
# Reads GEMINI_API_KEY (and optional GEMINI_MODEL) from .env; the key is passed
# to kubectl through a temporary file, never on the command line.
set -euo pipefail
cd "$(dirname "$0")/../../.."
NS=k8s-investigator
AGENT_SA="system:serviceaccount:${NS}:k8s-investigator-agent"

echo "== Building images inside minikube"
minikube image build -t k8s-investigator-agent:local .
minikube image build -t k8s-mcp-server:local -f mcp_server/Dockerfile .

echo "== MCP server (read-only RBAC), ServiceAccount-token auth"
sed 's#image: IMAGE#image: k8s-mcp-server:local#' mcp_server/k8s/mcp-server.yaml | kubectl apply -f -
# The manifest references this Secret for static mode; unused in serviceaccount mode.
kubectl -n "$NS" get secret k8s-mcp-auth >/dev/null 2>&1 ||
  kubectl -n "$NS" create secret generic k8s-mcp-auth \
    --from-literal=token="$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')"
kubectl -n "$NS" set env deployment/k8s-mcp-server \
  MCP_AUTH_MODE=serviceaccount MCP_ALLOWED_SERVICEACCOUNTS="$AGENT_SA"

echo "== Tool policy ConfigMap (owned by the platform team)"
kubectl -n "$NS" create configmap agent-tool-policy \
  --from-file=tool_policy.yaml=app/tool_policy.yaml --dry-run=client -o yaml | kubectl apply -f -

echo "== Gemini API key Secret"
tmp="$(mktemp)"
trap 'rm -f "$tmp"' EXIT
grep -E '^GEMINI_API_KEY=' .env > "$tmp" || { echo "GEMINI_API_KEY missing in .env" >&2; exit 1; }
kubectl -n "$NS" create secret generic agent-secrets --from-env-file="$tmp" \
  --dry-run=client -o yaml | kubectl apply -f -
rm -f "$tmp"

echo "== Agent"
kubectl apply -f deployment/k8s/in-cluster/agent.yaml
model="$(grep -E '^GEMINI_MODEL=' .env | cut -d= -f2- || true)"
if [ -n "$model" ]; then
  kubectl -n "$NS" set env deployment/k8s-investigator-agent GEMINI_MODEL="$model"
fi
# Pick up rebuilt images with the same tag.
kubectl -n "$NS" rollout restart deployment/k8s-mcp-server deployment/k8s-investigator-agent
kubectl -n "$NS" rollout status deployment/k8s-mcp-server --timeout=180s
kubectl -n "$NS" rollout status deployment/k8s-investigator-agent --timeout=300s

echo "== Permission checks"
echo -n "agent SA can list pods via the API:   "; kubectl auth can-i list pods --as="$AGENT_SA" || true
echo -n "agent SA can read secrets via the API: "; kubectl auth can-i get secrets --as="$AGENT_SA" || true
echo -n "MCP SA can read secrets:               "; kubectl auth can-i get secrets --as="system:serviceaccount:${NS}:k8s-mcp-server" || true
echo -n "MCP SA can delete pods:                "; kubectl auth can-i delete pods --as="system:serviceaccount:${NS}:k8s-mcp-server" || true
echo "Done. kubectl -n $NS port-forward svc/k8s-investigator-agent 8080:80"
