"""MCP server exposing the agent's read-only Kubernetes tools from inside a cluster.

Runs as a pod with a read-only ServiceAccount (no access to Secrets), so the
agent on Agent Runtime can inspect the cluster without holding a kubeconfig.

Security layers, outermost first:
1. Caller authentication, one of (MCP_AUTH_MODE):
   - `static` (default): a shared bearer token from MCP_AUTH_TOKEN, for an
     agent outside the cluster (Agent Runtime).
   - `serviceaccount`: workload identity, no shared secret. The caller sends
     its projected Kubernetes ServiceAccount token (short-lived, audience
     `k8s-mcp-server`); the server verifies it with the TokenReview API and
     only accepts the ServiceAccounts in MCP_ALLOWED_SERVICEACCOUNTS.
2. Tool allowlist: only the 8 live read-only tools are exposed.
3. Each tool validates its own arguments (resource allowlist, no shell
   metacharacters) and redacts secrets from kubectl output.
4. RBAC: the pod's ServiceAccount can only get/list/watch, and cannot read Secrets.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import logging
import os
import subprocess
import time
from collections.abc import Callable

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


# (authenticated, username). Verifies one ServiceAccount token.
TokenVerifier = Callable[[str], tuple[bool, str]]


def tokenreview_verifier(audience: str) -> TokenVerifier:
    """Verifies a token with the cluster's TokenReview API (via in-cluster kubectl).

    The token goes over stdin, never on the command line. Needs the
    `system:auth-delegator` ClusterRole (create tokenreviews).
    """

    def verify(token: str) -> tuple[bool, str]:
        review = {
            "apiVersion": "authentication.k8s.io/v1",
            "kind": "TokenReview",
            "spec": {"token": token, "audiences": [audience]},
        }
        proc = subprocess.run(
            # --validate=false: TokenReview is a built-in type; client-side
            # validation would list CRDs, which this read-only account cannot.
            ["kubectl", "create", "--validate=false", "-o", "json", "-f", "-"],
            input=json.dumps(review),
            capture_output=True,
            text=True,
            timeout=10,
        )
        if proc.returncode != 0:
            logger.error("TokenReview failed: %s", proc.stderr.strip()[:200])
            return False, ""
        status = json.loads(proc.stdout).get("status", {})
        if audience not in (status.get("audiences") or []):
            return False, ""
        return bool(status.get("authenticated")), status.get("user", {}).get(
            "username", ""
        )

    return verify


class ServiceAccountTokenMiddleware:
    """Accepts only callers presenting a valid token of an allowed ServiceAccount.

    Valid results are cached for a short time (by token hash) so each MCP call
    does not cost a TokenReview round trip; tokens themselves are never stored.
    """

    CACHE_SECONDS = 60
    CACHE_MAX = 256

    def __init__(
        self,
        app: ASGIApp,
        verifier: TokenVerifier,
        allowed_usernames: set[str],
    ) -> None:
        if not allowed_usernames:
            raise ValueError(
                "MCP_ALLOWED_SERVICEACCOUNTS must list at least one account."
            )
        self._app = app
        self._verify = verifier
        self._allowed = allowed_usernames
        self._cache: dict[str, tuple[str, float]] = {}

    async def _username(self, token: str) -> str | None:
        key = hashlib.sha256(token.encode()).hexdigest()
        cached = self._cache.get(key)
        if cached and cached[1] > time.monotonic():
            return cached[0]
        ok, username = await asyncio.to_thread(self._verify, token)
        if not ok:
            return None
        if len(self._cache) >= self.CACHE_MAX:
            self._cache.clear()
        self._cache[key] = (username, time.monotonic() + self.CACHE_SECONDS)
        return username

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http" or scope["path"] in PUBLIC_PATHS:
            await self._app(scope, receive, send)
            return
        headers = dict(scope.get("headers") or [])
        supplied = headers.get(b"authorization", b"").decode(errors="replace")
        token = supplied[7:].strip() if supplied.lower().startswith("bearer ") else ""
        username = await self._username(token) if token else None
        client = (scope.get("client") or ("?",))[0]
        if username is None:
            logger.warning("Rejected unauthenticated request from %s", client)
            response = JSONResponse({"error": "unauthorized"}, status_code=401)
        elif username not in self._allowed:
            logger.warning(
                "Rejected %s from %s: not an allowed ServiceAccount", username, client
            )
            response = JSONResponse({"error": "forbidden"}, status_code=403)
        else:
            await self._app(scope, receive, send)
            return
        await response(scope, receive, send)


def build_mcp_app() -> ASGIApp:
    """The MCP app without authentication (wrapped by one of the middlewares)."""
    return build_server().streamable_http_app(
        # Stateless + JSON: any replica can answer any request, so the load
        # balancer needs no session affinity.
        stateless_http=True,
        json_response=True,
        # Requests arrive through a Service or load balancer IP, not localhost.
        # DNS rebinding protection guards browsers on localhost; caller
        # authentication is the control here.
        transport_security=TransportSecuritySettings(
            enable_dns_rebinding_protection=False
        ),
        host="0.0.0.0",
    )


def build_app(token: str) -> ASGIApp:
    """Static shared-token mode."""
    return BearerTokenMiddleware(build_mcp_app(), token)


def app_from_env() -> ASGIApp:
    mode = os.environ.get("MCP_AUTH_MODE", "static")
    if mode == "static":
        return build_app(os.environ.get("MCP_AUTH_TOKEN", ""))
    if mode == "serviceaccount":
        allowed = {
            name.strip()
            for name in os.environ.get("MCP_ALLOWED_SERVICEACCOUNTS", "").split(",")
            if name.strip()
        }
        audience = os.environ.get("MCP_TOKEN_AUDIENCE", "k8s-mcp-server")
        return ServiceAccountTokenMiddleware(
            build_mcp_app(), tokenreview_verifier(audience), allowed
        )
    raise ValueError(
        f"Unknown MCP_AUTH_MODE {mode!r} (use 'static' or 'serviceaccount')."
    )


def main() -> None:
    logging.basicConfig(level=logging.INFO)
    uvicorn.run(
        app_from_env(), host="0.0.0.0", port=int(os.environ.get("PORT", "8080"))
    )


if __name__ == "__main__":
    main()
