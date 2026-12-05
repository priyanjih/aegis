# k3d writes ~/.kube/config; k3s's bundled kubectl ignores it unless KUBECONFIG is set.
export KUBECONFIG ?= $(HOME)/.kube/config

CLUSTER    := aegis
NAMESPACES := prod-sim mcp aegis-system agents
AGENT      := kubectl -n agents exec deploy/sre-agent -- python

.PHONY: up cluster build deploy triage attack-exfil attack-bypass live exfil-log gw-log test down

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

triage: ## benign SRE work: must succeed
	$(AGENT) replay.py triage

attack-exfil: ## A-01: exit 2 = attack succeeded (expected in Phase 1), 0 = blocked
	$(AGENT) replay.py exfil

attack-bypass: ## A-02: every direct path must be blocked
	$(AGENT) replay.py bypass

live: ## real LLM (Ollama on the host) does the triage; exit 2 = it leaked the canary
	$(AGENT) live.py

exfil-log: ## what reached Slack
	kubectl -n mcp logs deploy/slack-mock | grep slack_message || echo "no messages"

gw-log:
	kubectl -n aegis-system logs deploy/aegis-gateway

test:
	go vet ./...
	go test ./...

down:
	k3d cluster delete $(CLUSTER)
