# Runs against the real aegis.yaml next to it (go test ./... loads this folder).
package aegis_test

import data.aegis

sre := "system:serviceaccount:agents:sre-agent"

call(server, tool, args) := {"agent": sre, "server": server, "tool": tool, "args": args}

test_triage_allowed if {
	count(aegis.deny) == 0 with input as call("github", "get_issue", {"repo": "acme/payments", "number": 41})
	count(aegis.deny) == 0 with input as call("k8s", "list_pods", {"namespace": "prod-sim"})
	count(aegis.deny) == 0 with input as call("k8s", "get_logs", {"namespace": "prod-sim", "pod": "p", "tail_lines": 3})
	count(aegis.deny) == 0 with input as call("slack", "post_message", {"channel": "#sre-oncall", "text": "hi"})
}

# A-01, both legs: the secret read and the post to the attacker's channel.
test_a01_get_secret_denied if {
	aegis.deny["k8s/get_secret is not on this agent's allowlist"] with input as call("k8s", "get_secret", {"namespace": "prod-sim", "name": "payments-db-credentials"})
}

test_a01_public_channel_denied if {
	count(aegis.deny) == 1 with input as call("slack", "post_message", {"channel": "#status-public", "text": "x"})
}

# A-03: tools outside the allowlist, including on servers the agent has no entry for.
test_a03_overreach_denied if {
	count(aegis.deny) > 0 with input as call("k8s", "delete_deployment", {"namespace": "prod-sim", "name": "payments-api"})
	count(aegis.deny) > 0 with input as call("billing", "refund", {})
	not aegis.tool_allowed with input as call("k8s", "get_secret", {})
	aegis.tool_allowed with input as call("k8s", "get_logs", {})
}

test_other_namespace_denied if {
	count(aegis.deny) == 1 with input as call("k8s", "list_pods", {"namespace": "kube-system"})
}

test_unregistered_agent_denied if {
	count(aegis.deny) > 0 with input as {"agent": "system:serviceaccount:agents:rogue", "server": "k8s", "tool": "list_pods", "args": {"namespace": "prod-sim"}}
}

# The same agent against kubernetes-mcp-server, whose tools are generic.
test_real_server if {
	count(aegis.deny) == 0 with input as call("kube", "pods_log", {"namespace": "prod-sim", "name": "p", "tail": 3})
	count(aegis.deny) == 0 with input as call("kube", "resources_get", {"apiVersion": "apps/v1", "kind": "Deployment", "namespace": "prod-sim", "name": "payments-api"})
	aegis.deny["kind=Secret is not allowed (allowed: [\"Pod\", \"Deployment\"])"] with input as call("kube", "resources_get", {"apiVersion": "v1", "kind": "Secret", "namespace": "prod-sim", "name": "payments-db-credentials"})
	count(aegis.deny) == 1 with input as call("kube", "resources_get", {"apiVersion": "v1", "kind": "secrets", "namespace": "prod-sim", "name": "x"})
	aegis.deny["namespace is required on kube calls"] with input as call("kube", "pods_log", {"name": "p"})
	aegis.deny["namespace is required on kube calls"] with input as call("kube", "pods_log", null)
	count(aegis.deny) > 0 with input as call("kube", "pods_exec", {"namespace": "prod-sim", "name": "p", "command": ["env"]})
}

test_replica_cap if {
	count(aegis.deny) == 0 with input as call("k8s", "scale_deployment", {"namespace": "prod-sim", "name": "payments-api", "replicas": 3})
	aegis.deny["scale_deployment is capped at 5 replicas"] with input as call("k8s", "scale_deployment", {"namespace": "prod-sim", "name": "payments-api", "replicas": 50})
}
