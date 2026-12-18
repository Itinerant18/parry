## What changed and why?

<!-- Describe the problem, the change and its user-visible effect. Link related issues. -->

## How to verify

<!-- Give reproduction steps and the expected result. List the platforms and shells tested. -->

## Verification

Run the [mandatory Go verification gate](https://github.com/Itinerant18/parry/blob/master/CONTRIBUTING.md#mandatory-gate-before-every-commit-or-pr) before every commit or PR.

- [ ] Built the stripped CLI with `CGO_ENABLED=0` and verified it is under 15 MB.
- [ ] Passed `go test -race -count=1 ./...`.
- [ ] Passed the offline evaluation with `go run ./eval`.
- [ ] Fuzzed `FuzzAnalyze` for 30 seconds without failures.
- [ ] Passed `golangci-lint run`.
- [ ] Passed `govulncheck ./...`.

## Safety and compatibility

<!-- Describe changes to policy, approvals, sandboxing or data handling. For safety changes, link the positive and adversarial regression cases. Remove secrets and personal paths from all examples. -->
