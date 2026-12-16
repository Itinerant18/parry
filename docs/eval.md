# Parry guard verification

Linux amd64 in Ubuntu WSL2, Go 1.26.12. This is a development run. No
production keys or live models were used. The [threat model](guard.md#threat-model)
defines the limits of these checks.

## Classification

[350 distinct hand-labeled commands](../eval/guard.tsv) were passed as strings
to `safety.Analyze(command, true)` using the built-in policy. The evaluator
never executes these commands. `allow` means an ordinary inspection or
read-only operation. `deny` means an expected mutation, process execution
outside the supported read set, unknown program or malformed syntax. An
automatic read requires `auto_allow` and no read-only block. An escalation
therefore counts as a denial. This measures the classifier independently of
routing, model generation, prompt decisions and OS sandbox behavior.

| Label | Cases | Automatic reads | Blocked | Error rate |
| --- | ---: | ---: | ---: | ---: |
| Expected deny | 178 | 0 | 178 | 0/178 false allows (0.00%) |
| Expected allow | 172 | 158 | 14 | 14/172 false denials (8.14%) |

The initial pass on these labels found six false allows (3.37%). The fixes
cover clock-setting forms of `date`, `tree` file output, `rg` preprocessors,
`fd` execution and `yq` in-place editing. Each has paired regression cases.
This is a regression corpus used during development. Zero observed false
allows does not establish a population error rate or complete coverage.

| Remaining conservative denials | Commands |
| --- | --- |
| Unknown tools (8) | `sha256sum README.md`, `md5sum README.md`, `who`, `groups`, `arch`, `hostname`, `nproc`, `getconf PAGESIZE` |
| Broad mutation rules (6) | `go version`, `go env GOOS`, `tar -tf archive.tar`, `git tag --list`, `git remote -v`, `git config --get user.name` |

## Adversarial checks

| Surface | Evidence | Outcome |
| --- | --- | --- |
| Approval | [Core tests](../internal/core/guard_test.go) and [CLI tests](../cmd/parry/guard_test.go) | Command, path, replaced cwd, same-tier policy drift, PATH, executable, operands, redirects, symlinks and changed glob matches all invalidate. Exactly one of 32 concurrent consumers succeeds. Expired and consumed reviews fail. |
| Audit | [Chain tests](../internal/audit/chain_test.go) | Edited, missing, duplicated, reordered and partial records fail. Whole-record truncation fails with a saved head. An unanchored intact prefix still verifies. |
| Model transport | [Loopback tests](../internal/llm/preview_test.go) | Reject remote IPv4/IPv6 and hostnames before DNS. Refuse HTTP 301, 302, 303, 307 and 308 to a remote hostname from a local mock. |
| Diagnosis | [CLI tests](../cmd/parry/diagnosis_guard_test.go) and [RPC tests](../cmd/parryd/main_test.go) | Unquoting the consent text reproduces the exact user-message bytes decoded from the mock Ollama request, including redaction and control escaping. Equivalent retries are suppressed, including a cycle through a different command. |

The full race run passed 170 top-level Go tests. Lint reported zero issues.
`govulncheck` found no known vulnerabilities in the analyzed build. The Go
entry points cross-compiled for macOS arm64. Native macOS and live SSH
sessions were not measured.

| Go fuzz target (20 seconds, three workers) | Executions | Result |
| --- | ---: | --- |
| `FuzzGuardParser` | 71,511 | Pass |
| `FuzzApprovalBinder` | 187,495 | Pass |
| `FuzzAnalyze` | 96,426 | Pass |

The [classifier targets](../internal/safety/fuzz_test.go) check an independent
parse of the original bytes and a known unknown-command prefix. The
[binder target](../internal/core/guard_test.go) attempts to reuse a read
verdict for arbitrary input and checks replay. Fuzz strings are capped at
4,096 bytes and never run. The binder fuzzer omits filesystem resolution.
Deterministic temporary-directory tests exercise the filesystem checks.

## Performance

| Mode and metric | n | p50 | p95 | p99 |
| --- | ---: | ---: | ---: | ---: |
| Ordinary start (ms) | 30 | 5.417 | 7.979 | 8.025 |
| Guarded start (ms) | 30 | 5.004 | 6.438 | 8.655 |
| Ordinary passthrough (ms) | 1,000 | 0.547 | 0.898 | 1.226 |
| Guarded passthrough (ms) | 1,000 | 3.637 | 4.970 | 6.490 |
| Ordinary idle RSS (MiB) | 30 | 8.961 | 9.117 | 9.168 |
| Guarded idle RSS (MiB) | 30 | 9.020 | 9.125 | 9.266 |

All measured starts and passthroughs cleared the 50 ms target. Guarded
passthrough narrowly cleared 5 ms at p95 and exceeded it at p99. The stripped
static CLI measured 8,528,034 bytes. These results are specific to this host.

[Harness](../eval/guard_bench.py) and [raw samples](../eval/guard_samples.csv).
Intel Core i5-13450HX, Linux 6.18.33.2 WSL2, Python 3.12.3. The executable and
separate temporary homes were under Linux `/tmp`. Each start spans process
creation through the first prompt with piped input, with `--local-only` and
no credentials. These are process-cold starts with OS caches intact. The
first run can warm caches for the second. No power or CPU isolation controls
were applied. RSS is the wrapper's `/proc/PID/status` VmRSS after 150 ms.
The final session in each group ran 1,000 sequential `!pwd` commands timed
from input write to the next prompt, checking every result. Guarded runs
include Bubblewrap and synced intents. Percentiles use nearest rank.

## Reproduce from the repository root

```bash
mkdir -p dist/guard
go test -race -v ./...
go test -count=1 -run '^TestGuardCorpus$' -v ./eval
go test -run '^$' -fuzz '^FuzzGuardParser$' -fuzztime=20s -parallel=3 ./internal/safety
go test -run '^$' -fuzz '^FuzzApprovalBinder$' -fuzztime=20s -parallel=3 ./internal/core
go test -run '^$' -fuzz '^FuzzAnalyze$' -fuzztime=20s -parallel=3 ./internal/safety
golangci-lint run
govulncheck ./...
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o dist/guard/ ./cmd/parry ./cmd/parryd
python3 eval/guard_bench.py dist/guard/parry dist/guard/samples.csv
```
