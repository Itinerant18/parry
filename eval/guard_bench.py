"""Linux, Python 3.10+. Run from Parry's root with a stripped Linux build."""
import csv
import math
import os
from pathlib import Path
import platform
import select
import shutil
import subprocess
import sys
import tempfile
import time

STARTS = 30
COMMANDS = 1000
MARKER = "\u276f ".encode()


def prompt(child):
    output = bytearray()
    while not output.endswith(MARKER):
        if len(output) > 65536 or not select.select([child.stdout], [], [], 10)[0]:
            raise RuntimeError("prompt not ready")
        chunk = os.read(child.stdout.fileno(), 4096)
        if not chunk:
            raise RuntimeError(output.decode(errors="replace"))
        output.extend(chunk)
    return bytes(output)


def measure(directory, binary, guarded, writer):
    mode = "guard" if guarded else "ordinary"
    argv = [binary, "--local-only"]
    if guarded:
        argv.append("--guard")
    home = directory / mode
    home.mkdir()
    env = dict(HOME=str(home), PATH="/usr/bin:/bin", TERM="dumb",
               SHELL="/bin/sh", NO_COLOR="1", LANG="C.UTF-8")
    data = {}

    def record(metric, value):
        series = data.setdefault(metric, [])
        series.append(value)
        writer.writerow([mode, metric, len(series), f"{value:.6f}"])

    for i in range(STARTS):
        start = time.perf_counter_ns()
        with subprocess.Popen(argv, cwd=home, env=env, stdin=subprocess.PIPE,
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT) as proc:
            try:
                banner = prompt(proc)
                record("startup_ms", (time.perf_counter_ns()-start)/1e6)
                if guarded and b"Linux bubblewrap" not in banner:
                    raise RuntimeError("guard needs Bubblewrap for this benchmark")
                time.sleep(0.15)
                status = Path(f"/proc/{proc.pid}/status").read_text()
                kib = next(int(x.split()[1]) for x in status.splitlines() if x.startswith("VmRSS:"))
                record("idle_MiB", kib/1024)
                if i == STARTS-1:
                    for _ in range(COMMANDS):
                        start = time.perf_counter_ns()
                        proc.stdin.write(b"!pwd\n")
                        proc.stdin.flush()
                        response = prompt(proc)
                        elapsed = time.perf_counter_ns()-start
                        if str(home).encode() not in response.splitlines():
                            raise RuntimeError(response)
                        record("passthrough_ms", elapsed/1e6)
                proc.stdin.write(b":quit\n")
                proc.stdin.flush()
                if proc.wait(5):
                    raise RuntimeError("Parry exited abnormally")
            finally:
                if proc.poll() is None:
                    proc.kill()
    for metric, series in data.items():
        s = sorted(series)
        values = [s[math.ceil(len(s)*p)-1] for p in (.5, .95, .99)]
        print(mode, metric, len(s), "p50/p95/p99", *(f"{x:.3f}" for x in values), flush=True)


if __name__ == "__main__":
    print(platform.platform(), "python", platform.python_version(), flush=True)
    print(next(x for x in Path("/proc/cpuinfo").read_text().splitlines()
               if x.startswith("model name")), flush=True)
    with tempfile.TemporaryDirectory(dir="/tmp") as root, open(sys.argv[2], "w", newline="") as out:
        directory = Path(root)
        binary = shutil.copy2(sys.argv[1], directory / "parry")
        writer = csv.writer(out, lineterminator="\n")
        writer.writerow(["mode", "metric", "sample", "value"])
        for guard in (False, True):
            measure(directory, binary, guard, writer)
