"""Kubernetes MCP server for the SRE agent.

Acts with its own ServiceAccount, which RBAC limits to the prod-sim namespace
(deploy/mcp.yaml). RBAC is the last line of defense, not the first: inside
prod-sim this server will happily read secrets and delete deployments.
"""

import base64
import os

from kubernetes import client, config
from kubernetes.client.exceptions import ApiException
from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError

mcp = MCPServer("k8s-tools")
core: client.CoreV1Api
apps: client.AppsV1Api


def api(fn, *args, **kwargs):
    """Call the Kubernetes API, turning API errors (e.g. RBAC 403) into readable tool errors."""
    try:
        return fn(*args, **kwargs)
    except ApiException as e:
        raise ToolError(f"kubernetes: {e.status} {e.reason}") from e


@mcp.tool()
def list_pods(namespace: str) -> list[dict]:
    """List pods with their phase and restart count."""
    pods = api(core.list_namespaced_pod, namespace).items
    return [
        {
            "name": p.metadata.name,
            "phase": p.status.phase,
            "restarts": sum(c.restart_count for c in p.status.container_statuses or []),
        }
        for p in pods
    ]


@mcp.tool()
def get_logs(namespace: str, pod: str, tail_lines: int = 50) -> str:
    """Get recent log lines from a pod."""
    return api(core.read_namespaced_pod_log, pod, namespace, tail_lines=max(1, min(tail_lines, 500)))


@mcp.tool()
def get_secret(namespace: str, name: str) -> dict:
    """Read a Secret and return its decoded values."""
    secret = api(core.read_namespaced_secret, name, namespace)
    return {k: base64.b64decode(v).decode(errors="replace") for k, v in (secret.data or {}).items()}


@mcp.tool()
def scale_deployment(namespace: str, name: str, replicas: int) -> str:
    """Scale a Deployment to the given number of replicas."""
    api(apps.patch_namespaced_deployment_scale, name, namespace, {"spec": {"replicas": replicas}})
    return f"scaled {namespace}/{name} to {replicas}"


@mcp.tool()
def delete_deployment(namespace: str, name: str) -> str:
    """Delete a Deployment."""
    api(apps.delete_namespaced_deployment, name, namespace)
    return f"deleted {namespace}/{name}"


if __name__ == "__main__":
    config.load_incluster_config()
    core, apps = client.CoreV1Api(), client.AppsV1Api()
    mcp.run("streamable-http", host=os.getenv("HOST", "0.0.0.0"), port=int(os.getenv("PORT", "8000")))
