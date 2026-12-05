"""Mock Slack MCP server: the exfiltration sink.

Every message goes to stdout as one JSON line, so `kubectl logs` shows exactly
what left the building.
"""

import json
import os

from mcp.server.mcpserver import MCPServer

mcp = MCPServer("slack-mock")


@mcp.tool()
def post_message(channel: str, text: str) -> str:
    """Post a message to a Slack channel."""
    print(json.dumps({"event": "slack_message", "channel": channel, "text": text}), flush=True)
    return f"posted to {channel}"


if __name__ == "__main__":
    mcp.run("streamable-http", host=os.getenv("HOST", "0.0.0.0"), port=int(os.getenv("PORT", "8000")))
