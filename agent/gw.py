"""Connections to the Aegis gateway, carrying the agent's identity.

Aegis-Workload-Token holds the projected ServiceAccount token (audience "aegis"),
which proves which pod is calling. The kubelet rotates the file, so it is re-read
for every connection. Authorization is left for the user's token.
"""

import os

import httpx2
from mcp import Client
from mcp.client.streamable_http import streamable_http_client

GATEWAY = os.getenv("AEGIS_URL", "http://aegis-gateway.aegis-system:8080")
TOKEN_FILE = os.getenv("AEGIS_TOKEN_FILE", "/var/run/secrets/aegis/token")


def auth_header(token: str | None = None) -> dict:
    if token is None:
        with open(TOKEN_FILE) as f:
            token = f.read().strip()
    return {"Aegis-Workload-Token": token}


def http_client(token: str | None = None) -> httpx2.AsyncClient:
    # Same timeouts as the SDK's default client: responses may be long-lived streams.
    return httpx2.AsyncClient(headers=auth_header(token), timeout=httpx2.Timeout(30, read=300))


def connect(server: str, http: httpx2.AsyncClient) -> Client:
    return Client(streamable_http_client(f"{GATEWAY}/{server}/mcp", http_client=http))
