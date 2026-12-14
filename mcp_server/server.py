"""MCP server exposing the agent's read-only Kubernetes tools from inside a cluster.

Runs as a pod with a read-only ServiceAccount (no access to Secrets), so the
agent on Agent Runtime can inspect the cluster without holding a kubeconfig.

Security layers, outermost first:
1. Bearer token: every /mcp request must carry `Authorization: Bearer <token>`
   (token from the MCP_AUTH_TOKEN env var, mounted from a Kubernetes Secret).
2. Tool allowlist: only the 8 live read-only tools are exposed.
3. Each tool validates its own arguments (resource allowlist, no shell
   metacharacters) and redacts secrets from kubectl output.
4. RBAC: the pod's ServiceAccount can only get/list/watch, and cannot read Secrets.
"""

from __future__ import annotations

import hmac
import logging
import os

import uvicorn
from mcp.server.mcpserver import MCPServer
from mcp.server.transport_security import TransportSecuritySettings
from starlette.requests import Request
from starlette.responses import JSONResponse, PlainTextResponse
from starlette.types import ASGIApp, Receive, Scope, Send

from app.tools import (
    get_deployment_history,
    get_nodes_info,
    get_pod_events,
    get_pod_logs,
    kubectl_describe,
    kubectl_events,
    kubectl_get,
    kubectl_top,
)

logger = logging.getLogger("k8s_mcp_server")

LIVE_TOOLS = [
    get_pod_logs,
    get_pod_events,
    get_deployment_history,
    get_nodes_info,
    kubectl_get,
    kubectl_describe,
    kubectl_events,
    kubectl_top,
]

# Paths that skip auth: Kubernetes liveness/readiness probes only.
PUBLIC_PATHS = frozenset({"/healthz"})


class BearerTokenMiddleware:
    """Rejects any request without the expected bearer token (constant-time compare)."""

    def __init__(self, app: ASGIApp, token: str) -> None:
        if len(token) < 32:
            raise ValueError("MCP_AUTH_TOKEN must be at least 32 characters.")
        self._app = app
        self._expected = f"Bearer {token}".encode()

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http" or scope["path"] in PUBLIC_PATHS:
            await self._app(scope, receive, send)
            return
        headers = dict(scope.get("headers") or [])
        supplied = headers.get(b"authorization", b"")
        if not hmac.compare_digest(supplied, self._expected):
            client = (scope.get("client") or ("?",))[0]
            logger.warning(
                "Rejected unauthenticated request from %s to %s", client, scope["path"]
            )
            response = JSONResponse({"error": "unauthorized"}, status_code=401)
            await response(scope, receive, send)
            return
        await self._app(scope, receive, send)


def build_server() -> MCPServer:
    server = MCPServer(
        name="k8s-investigator-tools",
        instructions="Read-only Kubernetes inspection tools (pods, logs, events, nodes, deployments).",
    )
    for tool in LIVE_TOOLS:
        server.add_tool(tool)

    @server.custom_route("/healthz", methods=["GET"])
    async def healthz(_request: Request) -> PlainTextResponse:
        return PlainTextResponse("ok")

    return server


def build_app(token: str) -> ASGIApp:
    starlette_app = build_server().streamable_http_app(
        # Stateless + JSON: any replica can answer any request, so the load
        # balancer needs no session affinity.
        stateless_http=True,
        json_response=True,
        # Requests arrive through the load balancer's IP, not localhost. DNS
        # rebinding protection guards browsers on localhost; the bearer token
        # is the control here.
        transport_security=TransportSecuritySettings(
            enable_dns_rebinding_protection=False
        ),
        host="0.0.0.0",
    )
    return BearerTokenMiddleware(starlette_app, token)


def main() -> None:
    logging.basicConfig(level=logging.INFO)
    token = os.environ.get("MCP_AUTH_TOKEN", "")
    uvicorn.run(
        build_app(token), host="0.0.0.0", port=int(os.environ.get("PORT", "8080"))
    )


if __name__ == "__main__":
    main()
