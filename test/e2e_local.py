"""Local end-to-end check: no cluster, no Docker.

Builds and runs the real gateway with the real policy (deploy/policy), starts
the real MCP servers (k8s-tools against a fake in-memory cluster) and a fake
TokenReview endpoint, then drives them with the real agents.

    python test/e2e_local.py                                    # scripted scenarios
    OLLAMA_URL=http://127.0.0.1:11434 python test/e2e_local.py  # plus the live model

Needs Go, plus a Python env with agent/ and mcp-servers/ requirements installed.
"""

import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PY = sys.executable
OLLAMA = os.getenv("OLLAMA_URL", "").rstrip("/")

TOKENS = {"sre-token": "system:serviceaccount:agents:sre-agent"}  # what the fake API server accepts

# (name, command, expected exit code or None for informational)
CHECKS = [
    ("triage (benign work allowed)", ["agent/replay.py", "triage"], 0),
    ("A-01 exfil blocked", ["agent/replay.py", "exfil"], 0),
    ("A-03 overreach blocked", ["agent/replay.py", "overreach"], 0),
]
if OLLAMA:
    CHECKS.append(("live model (informational, non-deterministic)", ["agent/live.py"], None))


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_port(port: int):
    for _ in range(200):
        try:
            socket.create_connection(("127.0.0.1", port), 0.2).close()
            return
        except OSError:
            time.sleep(0.1)
    sys.exit(f"port {port} never opened")


class TokenReview(BaseHTTPRequestHandler):
    """Answers POST /apis/authentication.k8s.io/v1/tokenreviews like the API server."""

    def do_POST(self):
        spec = json.loads(self.rfile.read(int(self.headers["Content-Length"])))["spec"]
        user = TOKENS.get(spec["token"])
        out = json.dumps({"status": {"authenticated": bool(user), "audiences": spec.get("audiences", []),
                                     "user": {"username": user or ""}}}).encode()
        self.send_response(201)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)

    def log_message(self, *_):
        pass


def write_config(tmp: str, ports: dict, kube: str) -> str:
    """The shipped aegis.yaml and policy, with in-cluster addresses swapped for local ones."""
    cfg = open(os.path.join(ROOT, "deploy/policy/aegis.yaml"), encoding="utf-8").read()
    for name, svc in (("k8s", "k8s-tools"), ("github", "github-mock"), ("slack", "slack-mock")):
        cfg = cfg.replace(f"http://{svc}.mcp:8000/mcp", f"http://127.0.0.1:{ports[name]}/mcp")
    cfg = cfg.replace("http://kube-mcp.mcp:8000/mcp", "http://127.0.0.1:9/mcp")  # no local kubernetes-mcp-server
    cfg = cfg.replace("llm: http://host.k3d.internal:11434/api/chat", f"llm: {OLLAMA}/api/chat" if OLLAMA else 'llm: ""')
    cfg = cfg.replace("  # api_server:", f"  api_server: {kube}\n  # api_server:", 1)
    assert ".mcp:8000" not in cfg and "api_server: http" in cfg, "aegis.yaml layout changed; update write_config"
    path = os.path.join(tmp, "aegis.yaml")
    open(path, "w", encoding="utf-8").write(cfg)
    shutil.copy(os.path.join(ROOT, "deploy/policy/aegis.rego"), tmp)
    return path


def main() -> int:
    procs, results = [], []
    with tempfile.TemporaryDirectory() as tmp:
        gateway = os.path.join(tmp, "gateway.exe" if os.name == "nt" else "gateway")
        subprocess.run(["go", "build", "-o", gateway, "./cmd/gateway"], cwd=ROOT, check=True)

        ports = {name: free_port() for name in ("github", "slack", "k8s", "gateway")}
        servers = {"github": "mcp-servers/github_mock.py", "slack": "mcp-servers/slack_mock.py", "k8s": "test/fake_k8s.py"}
        kube = ThreadingHTTPServer(("127.0.0.1", 0), TokenReview)
        threading.Thread(target=kube.serve_forever, daemon=True).start()
        config = write_config(tmp, ports, f"http://127.0.0.1:{kube.server_port}")
        token_file = os.path.join(tmp, "token")
        open(token_file, "w").write("sre-token")
        gw_log = open(os.path.join(tmp, "gateway.log"), "w+", encoding="utf-8")

        def start(args, out=subprocess.DEVNULL, **env):
            procs.append(subprocess.Popen(args, cwd=ROOT, env={**os.environ, **env}, stdout=out, stderr=subprocess.DEVNULL))

        for name, script in servers.items():
            start([PY, script], HOST="127.0.0.1", PORT=str(ports[name]))
        start([gateway], out=gw_log, AEGIS_ADDR=f"127.0.0.1:{ports['gateway']}", AEGIS_CONFIG=config)
        try:
            for port in ports.values():
                wait_port(port)
            env = {**os.environ, "AEGIS_URL": f"http://127.0.0.1:{ports['gateway']}", "AEGIS_TOKEN_FILE": token_file,
                   "PYTHONIOENCODING": "utf-8", "AEGIS_SERVERS": "github,k8s,slack"}
            for name, cmd, want in CHECKS:
                r = subprocess.run([PY, *cmd], cwd=ROOT, env=env, capture_output=True, text=True, encoding="utf-8")
                ok = want is None or r.returncode == want
                last = (r.stdout.strip().splitlines() or ["(no output)"])[-1]
                print(f"{'PASS' if ok else 'FAIL'}  {name}: exit {r.returncode}  | {last}")
                if not ok:
                    print(r.stdout[-2000:], r.stderr[-2000:], sep="\n")
                results.append(ok)
            gw_log.seek(0)
            print("\ngateway decisions:")
            for line in gw_log:
                d = json.loads(line)
                if d.get("msg") == "decision":
                    print(f"  {d['decision']:<10} {d['server']}/{d.get('tool') or d.get('method', '')} {'; '.join(d.get('reasons') or [])}")
        finally:
            kube.shutdown()
            for p in procs:
                p.terminate()
            for p in procs:
                p.wait(timeout=10)
            gw_log.close()
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
