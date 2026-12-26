# Aegis tool-call policy. The gateway evaluates data.aegis.deny for every
# tools/call and allows the call only when the set is empty. Input:
#
#   {"agent": "sre-agent", "server": "k8s", "tool": "get_logs",
#    "args": {"namespace": "prod-sim", "pod": "..."},
#    "user": {"id": "alice", "agent": "sre-agent", "permissions": ["prod-sim-operators"]}}
#
# input.user is present only when the call carries a verified user token.
# data.agents comes from aegis.yaml, data.custom from other .rego files next to this
# one. The gateway refuses to start if that file has
# a mistake in it, so these rules don't check its shape.
package aegis

agent := data.agents[input.agent]

id := sprintf("%s/%s", [input.server, input.tool])

tool := agent.tools[id]

# Also asked on its own for each tool in a tools/list response, to hide the rest.
tool_allowed if agent.tools[id]

# Rules of your own, in package custom: deny contains "reason" if ...
# They can only deny more.
deny contains msg if some msg in data.custom.deny

deny contains msg if {
	not tool_allowed
	msg := sprintf("%s is not on this agent's allowlist", [id])
}

rules := object.union(object.get(tool, "args", {}), object.get(tool, "optional", {}))

# An argument without a rule is denied: it may be another name for a restricted one.
# One message for all of them, because the caller decides how many it sends.
deny contains msg if {
	tool_allowed
	unknown := [name | some name, _ in input.args; not rules[name]]
	count(unknown) > 0
	msg := sprintf("the policy for %s has no argument %s", [id, concat(", ", array.slice(sort(unknown), 0, 5))])
}

deny contains msg if {
	some name, value in input.args
	rule := rules[name]
	not fits(rule, value)
	msg := sprintf("%s=%v is not allowed (allowed: %v)", [name, value, shown(rule)])
}

fits("any", value) if not type_name(value) in {"object", "array"}

fits(rule, value) if {
	is_array(rule)
	value in rule
}

fits(rule, value) if {
	is_number(value)
	value >= rule.min
	value <= rule.max
}

shown(rule) := "any single value" if rule == "any"

shown(rule) := rule if rule != "any"

# Some servers fill in a default for an argument that is left out
# (kubernetes-mcp-server uses its own namespace), so it can't just be skipped.
deny contains msg if {
	some name, _ in tool.args
	not sent(name)
	msg := sprintf("%s is required on %s calls", [name, id])
}

sent(name) if _ = input.args[name]

# Without a user, an agent would act on its own authority: the confused deputy.
deny contains "this agent only acts for a signed-in user" if {
	agent.require_user
	not input.user
}

# Agent ∩ user: the agent may call the tool, and the user must hold the permission too.
deny contains msg if {
	need := tool.user_group
	not need in object.get(input, ["user", "permissions"], [])
	msg := sprintf("%s needs a user in %s (acting for: %s)", [id, need, object.get(input, ["user", "id"], "nobody")])
}
