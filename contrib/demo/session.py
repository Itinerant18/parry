"""Run the real CLI for docs/demo.tape with a disposable home and local planner."""

import json
import os
import shutil
import subprocess
import tempfile
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from threading import Thread


PLAN = {
    "command": "cp -n README.md README.bak",
    "summary": "Back up README.md without replacing an existing backup.",
    "tokens": [
        {"token": "cp", "role": "binary", "explanation": "Copy a file"},
        {"token": "-n", "role": "flag", "explanation": "Skip the copy if the destination exists"},
        {"token": "README.md", "role": "argument", "explanation": "Source file"},
        {"token": "README.bak", "role": "argument", "explanation": "Backup file"},
    ],
    "needs_clarification": False,
    "clarification_question": None,
    "target_os": "linux",
    "is_two_phase": False,
    "discovery_command": None,
    "dry_run_command": None,
    "rollback_hint": None,
    "model_risk_hint": "mutating",
}


class Planner(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass  # Keep HTTP logs off the terminal.

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        if (self.path != "/v1/chat/completions" or "Authorization" in self.headers
                or not 0 < length <= 1 << 20):
            self.send_error(400)
            return
        request = json.loads(self.rfile.read(length))
        if "back up README.md to README.bak" not in request["messages"][-1]["content"]:
            self.send_error(400)
            return
        choice = {"finish_reason": "stop", "message": {"content": json.dumps(PLAN)}}
        body = json.dumps({"choices": [choice]}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def release_binary(home, env):
    installed = shutil.which("parry")
    if installed:
        version = subprocess.check_output([installed, "--version"], env=env, text=True)
        if version.strip() == "parry 0.7.1":
            return Path(installed).resolve()

    # Compile only the tagged source, keeping the checkout and installed CLI intact.
    source = home / "source"
    source.mkdir()
    archive = subprocess.check_output(
        ["git", "archive", "v0.7.1", "--", "cmd", "internal", "go.mod", "go.sum"]
    )
    subprocess.run(["tar", "-x"], input=archive, cwd=source, check=True)
    subprocess.run(
        ["go", "build", "-trimpath", "-ldflags=-s -w -X main.version=0.7.1",
         "-o", "parry", "./cmd/parry"],
        cwd=source, env={**os.environ, "CGO_ENABLED": "0"}, check=True,
    )
    return source / "parry"


def record(home):
    repo = home / "parry"
    repo.mkdir()
    (repo / "README.md").write_text("# parry\n", encoding="utf-8")
    # Even a regression in the hard block must never fetch the example URL.
    (home / "curl").symlink_to("/bin/false")
    env = {
        "HOME": str(home), "PATH": f"{home}:/usr/bin:/bin", "SHELL": "/bin/bash",
        "LANG": "C.UTF-8", "TERM": "xterm-256color", "COLORTERM": "truecolor",
        "GIT_CONFIG_NOSYSTEM": "1",
    }
    binary = release_binary(home, env)
    for args in (["init", "-q", "-b", "master"], ["add", "README.md"]):
        subprocess.run(["git", *args], cwd=repo, env=env, check=True)

    with HTTPServer(("127.0.0.1", 0), Planner) as server:
        worker = Thread(target=server.serve_forever, args=(0.05,), daemon=True)
        worker.start()
        try:
            subprocess.run([
                binary, "--guard", "--local-only",
                "--provider", "openai", "--model", "local-demo",
                "--api-base", f"http://127.0.0.1:{server.server_port}/v1",
            ], cwd=repo, env=env, check=True)
        finally:
            server.shutdown()
            worker.join()
    if (repo / "README.bak").exists():
        raise RuntimeError("The demo must decline the proposed write")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="parry-demo-") as directory:
        record(Path(directory))
    print("Demo finished")
