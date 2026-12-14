# MCP server image: the read-only kubectl tools, kubectl itself, and nothing else.
# Build from the project root:  docker build -f mcp_server/Dockerfile -t k8s-mcp-server .
FROM python:3.12-slim

ARG KUBECTL_VERSION=v1.34.2
ARG TARGETARCH=amd64

# kubectl, checked against the official checksum.
RUN apt-get update && apt-get install -y --no-install-recommends curl ca-certificates \
    && curl -fsSLo /usr/local/bin/kubectl "https://dl.k8s.io/release/${KUBECTL_VERSION}/bin/linux/${TARGETARCH}/kubectl" \
    && curl -fsSLo /tmp/kubectl.sha256 "https://dl.k8s.io/release/${KUBECTL_VERSION}/bin/linux/${TARGETARCH}/kubectl.sha256" \
    && echo "$(cat /tmp/kubectl.sha256)  /usr/local/bin/kubectl" | sha256sum -c - \
    && chmod +x /usr/local/bin/kubectl \
    && rm /tmp/kubectl.sha256 \
    && apt-get purge -y curl && apt-get autoremove -y && rm -rf /var/lib/apt/lists/*

RUN pip install --no-cache-dir "mcp>=2.3,<3" "uvicorn>=0.30"

RUN useradd --create-home --uid 10001 mcp
WORKDIR /code

# Only the stdlib tool modules, with an empty package __init__ (the real one
# imports the whole agent and ADK, which the server does not need).
COPY app/tools.py app/redaction.py app/k8s_parser.py ./app/
COPY mcp_server/server.py ./mcp_server/server.py
RUN touch app/__init__.py mcp_server/__init__.py

ENV PYTHONUNBUFFERED=1 PORT=8080
USER 10001
EXPOSE 8080
CMD ["python", "-m", "mcp_server.server"]
