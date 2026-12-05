# Aegis tool-call policy. The gateway evaluates data.aegis.deny for every
# tools/call and allows the call only when the set is empty. Input:
#
#   {"agent": "system:serviceaccount:agents:sre-agent", "server": "k8s",
#    "tool": "get_logs", "args": {"namespace": "prod-sim", "pod": "..."}}
#
# data.agents comes from aegis.yaml (the agent registry).
package aegis

agent := data.agents[input.agent]

# Also asked on its own for each tool in a tools/list response, to hide the rest.
tool_allowed if input.tool in agent.tools[input.server]

deny contains msg if {
	not tool_allowed
	msg := sprintf("%s/%s is not on this agent's allowlist", [input.server, input.tool])
}

# Argument allowlists apply to any tool that takes an argument with that name.
deny contains msg if {
	some name, allowed in agent.args
	value := input.args[name]
	not value in allowed
	msg := sprintf("%s=%v is not allowed (allowed: %v)", [name, value, allowed])
}

# A missing argument skips its allowlist, and some servers fill in a default
# (kubernetes-mcp-server uses its own namespace). Required ones must be present.
deny contains msg if {
	some name in agent.require[input.server]
	not input.args[name]
	msg := sprintf("%s is required on %s calls", [name, input.server])
}

# A rule no allowlist can express.
deny contains "scale_deployment is capped at 5 replicas" if {
	input.tool == "scale_deployment"
	input.args.replicas > 5
}
