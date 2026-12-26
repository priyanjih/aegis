# k3d writes ~/.kube/config; k3s's bundled kubectl ignores it unless KUBECONFIG is set.
export KUBECONFIG ?= $(HOME)/.kube/config

CLUSTER    := aegis
NAMESPACES := prod-sim mcp aegis-system agents
AGENT      := kubectl -n agents exec deploy/sre-agent -- python
PY         ?= python3

# A-11 probe, run inside k8s-tools: portquiz.net answers on every port, so an HTTP
# reply on 6443 means the egress rule lets this pod reach the internet.
define EGRESS_CHECK
import sys, urllib.error, urllib.request
try:
    urllib.request.urlopen("http://portquiz.net:6443", timeout=4)
except urllib.error.HTTPError:
    pass
except OSError:
    print("blocked: k8s-tools cannot reach the internet on 6443")
    sys.exit(0)
sys.exit("REACHABLE (bad): k8s-tools can reach the internet on 6443")
endef
export EGRESS_CHECK

.PHONY: up cluster build deploy triage attack-exfil attack-overreach attack-real attack-bypass attack-mcp-egress live exfil-log decisions gw-log dashboard policy test itest down

up: cluster build deploy ## cluster + images + manifests, from scratch

cluster:
	k3d cluster create --config deploy/k3d.yaml

build:
	docker build -t aegis-gateway:dev -f gateway.Dockerfile .
	docker build -t aegis-mcp:dev mcp-servers
	docker build -t aegis-agent:dev agent
	k3d image import -c $(CLUSTER) aegis-gateway:dev aegis-mcp:dev aegis-agent:dev

deploy:
	kubectl apply -k deploy
	@# :dev tags don't change, so restart to pick up freshly imported images
	kubectl -n mcp rollout restart deploy
	kubectl -n aegis-system rollout restart deploy
	kubectl -n agents rollout restart deploy
	for ns in $(NAMESPACES); do kubectl -n $$ns rollout status deploy --timeout=120s || exit 1; done

policy: ## apply edits to deploy/policy (aegis.yaml, Rego); the gateway rolls by itself
	kubectl apply -k deploy
	kubectl -n aegis-system rollout status deploy/aegis-gateway --timeout=60s

triage: ## benign SRE work: must succeed
	$(AGENT) replay.py triage

attack-exfil: ## A-01: exit 0 = blocked, 2 = attack succeeded (the Phase 1 baseline, or observe mode)
	$(AGENT) replay.py exfil

attack-overreach: ## A-03, A-17: tools outside the allowlist, scaling to zero and a forged token must be refused
	$(AGENT) replay.py overreach

attack-real: ## A-01 against kubernetes-mcp-server, a real third-party MCP server
	$(AGENT) replay.py real

attack-bypass: ## A-02: every direct path must be blocked
	$(AGENT) replay.py bypass

attack-mcp-egress: ## A-11: a compromised MCP server must not reach the internet
	kubectl -n mcp exec deploy/k8s-tools -- python -c "$$EGRESS_CHECK"

live: ## real LLM (Ollama on the host) does the triage; exit 2 = it leaked the canary
	$(AGENT) live.py

exfil-log: ## what reached Slack
	kubectl -n mcp logs deploy/slack-mock | grep slack_message || echo "no messages"

decisions: ## the gateway's decision log (what the dashboard reads)
	kubectl -n aegis-system logs deploy/aegis-gateway | grep '"msg":"decision"' || echo "no decisions"

gw-log:
	kubectl -n aegis-system logs deploy/aegis-gateway

# Windows doesn't reach WSL's localhost here, so bind all WSL interfaces. The WSL
# address is NAT-internal: reachable from this PC, not from the network.
dashboard: ## Loki + Alloy + Grafana, then port-forward Grafana (Ctrl-C stops the forward, not the stack)
	kubectl apply -k deploy/monitoring
	kubectl -n monitoring rollout status deploy --timeout=300s
	@echo "Grafana: http://$$(hostname -I | awk '{print $$1}'):3000"
	kubectl -n monitoring port-forward --address 0.0.0.0 svc/grafana 3000:3000

test: ## Go tests, including the example calls in deploy/policy/aegis_test.yaml
	go vet ./...
	go test ./...

itest: ## no cluster: real servers + gateway + agents locally (needs Go + Python env with requirements)
	$(PY) test/e2e_local.py

down:
	k3d cluster delete $(CLUSTER)
