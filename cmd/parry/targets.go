package main

import (
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"mvdan.cc/sh/v3/syntax"

	"github.com/user/parry/internal/safety"
	"github.com/user/parry/internal/tui"
)

// The Docker preview uses a single stable stats format. Never turn free-form
// output, container names, or model guesses into shell arguments.
const (
	dockerStats   = "docker stats --no-stream --format '{{.ID}} {{.Name}} {{.MemUsage}}'"
	placeholder   = "<targets>"
	stopTemplate  = "docker stop '" + placeholder + "'"
	startTemplate = "docker start '" + placeholder + "'"
	// A full 16 KiB capture tail could hide earlier rows.
	maxDiscoveryBytes = 16 * 1024
)

var (
	memoryLimit = regexp.MustCompile(`(?i)\b(?:over|above|more than|greater than)\s+([0-9]+(?:\.[0-9]+)?)\s*([kmgt]?i?b)\b`)
	memoryUsage = regexp.MustCompile(`(?i)^([0-9]+(?:\.[0-9]+)?)([kmgt]?i?b)$`)
	containerID = regexp.MustCompile(`^[0-9a-f]{12}(?:[0-9a-f]{52})?$`)
)

func memoryBytes(match []string) (float64, error) {
	if len(match) != 3 {
		return 0, errors.New("unrecognized memory value")
	}
	value, err := strconv.ParseFloat(match[1], 64)
	if err != nil {
		return 0, err
	}
	switch strings.ToLower(match[2]) {
	case "b":
		return value, nil
	case "kb":
		return value * 1e3, nil
	case "mb":
		return value * 1e6, nil
	case "gb":
		return value * 1e9, nil
	case "tb":
		return value * 1e12, nil
	case "kib":
		return value * (1 << 10), nil
	case "mib":
		return value * (1 << 20), nil
	case "gib":
		return value * (1 << 30), nil
	case "tib":
		return value * (1 << 40), nil
	}
	return 0, errors.New("unrecognized memory unit")
}

type target struct {
	ID   string
	Row  string // display text, sanitized
	Over bool   // above the single explicit memory threshold, if any
}

// dockerRows validates every Phase 1 row; one malformed row refuses the
// whole set. limit is the matched threshold text, or "" when the request
// has none or more than one.
func dockerRows(intent, rows string) (targets []target, limit string, err error) {
	if len(rows) >= maxDiscoveryBytes {
		return nil, "", errors.New("container list may be truncated")
	}
	threshold := -1.0
	if limits := memoryLimit.FindAllStringSubmatch(intent, 2); len(limits) == 1 {
		if threshold, err = memoryBytes(limits[0]); err != nil {
			return nil, "", err
		}
		limit = limits[0][0]
	}
	for _, line := range strings.Split(strings.TrimSpace(rows), "\n") {
		fields := strings.Fields(line)
		if len(fields) != 5 || !containerID.MatchString(fields[0]) || fields[3] != "/" {
			return nil, "", errors.New("invalid Docker stats row")
		}
		used, err := memoryBytes(memoryUsage.FindStringSubmatch(fields[2]))
		if err != nil {
			return nil, "", err
		}
		targets = append(targets, target{
			ID:   fields[0],
			Row:  tui.Sanitize(strings.Join(fields, "  ")),
			Over: threshold >= 0 && used > threshold,
		})
	}
	return targets, limit, nil
}

// dockerTargets is the non-interactive selection: exactly the rows above
// one explicit threshold, as in v0.1.
func dockerTargets(intent, rows string) ([]string, error) {
	targets, limit, err := dockerRows(intent, rows)
	if err != nil {
		return nil, err
	}
	if limit == "" {
		return nil, errors.New("expected one explicit upper memory threshold")
	}
	var ids []string
	for _, t := range targets {
		if t.Over {
			ids = append(ids, t.ID)
		}
	}
	if len(ids) == 0 {
		return nil, errors.New("no containers exceed the requested memory threshold")
	}
	fmt.Printf("Matched %d container(s). Only the memory filter applies (%s). Review the IDs below.\n", len(ids), limit)
	return ids, nil
}

// assemble substitutes quoted targets for the single placeholder argument.
// The placeholder must be a whole, plain argument of one simple command: not
// the command name, a redirect target, or text inside an `sh -c` string.
// Callers must still run safety.Analyze on the result.
func assemble(template string, ids []string) (string, error) {
	if len(ids) == 0 {
		return "", errors.New("no targets selected")
	}
	quoted := make([]string, len(ids))
	for i, id := range ids {
		// Quoting stops shell syntax, not option parsing: `rm '-rf'` is
		// still a flag. Reject option-like and control-laden targets.
		if id == "" || strings.HasPrefix(id, "-") || id != tui.Sanitize(id) {
			return "", fmt.Errorf("unsafe target %q", tui.Sanitize(id))
		}
		q, err := syntax.Quote(id, syntax.LangBash)
		if err != nil {
			return "", err
		}
		quoted[i] = q
	}
	if strings.Count(template, placeholder) != 1 {
		return "", errors.New("template needs exactly one target placeholder")
	}
	f, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(template), "")
	if err != nil {
		return "", err
	}
	if len(f.Stmts) != 1 {
		return "", errors.New("template must be a single command")
	}
	st := f.Stmts[0]
	call, ok := st.Cmd.(*syntax.CallExpr)
	if !ok || len(call.Args) == 0 || len(st.Redirs) > 0 || len(call.Assigns) > 0 || st.Background || st.Negated || st.Coprocess {
		return "", errors.New("template must be a plain command")
	}
	for _, w := range call.Args[1:] {
		if isPlaceholder(w) {
			start, end := w.Pos().Offset(), w.End().Offset()
			return template[:start] + strings.Join(quoted, " ") + template[end:], nil
		}
	}
	return "", errors.New("target placeholder must be a plain argument")
}

func isPlaceholder(w *syntax.Word) bool {
	if len(w.Parts) != 1 {
		return false
	}
	switch p := w.Parts[0].(type) {
	case *syntax.SglQuoted:
		return !p.Dollar && p.Value == placeholder
	case *syntax.DblQuoted:
		lit, ok := singleLit(p.Parts)
		return ok && !p.Dollar && lit == placeholder
	}
	return false
}

func singleLit(parts []syntax.WordPart) (string, bool) {
	if len(parts) != 1 {
		return "", false
	}
	lit, ok := parts[0].(*syntax.Lit)
	if !ok {
		return "", false
	}
	return lit.Value, true
}

// verify re-runs the Phase 1 discovery command after a two-phase mutation
// succeeded and reports which targets are still listed (FEATURE_LIST V).
// It is READ_ONLY, sandboxed, captured, display-only and never diagnosed.
// Empty output is a valid answer here: every target is gone.
func (s *session) verify(raw, discovery string, ids []string) {
	if s.capture == nil || !s.hasSandbox || s.planOnly {
		return
	}
	v := safety.Analyze(discovery, true)
	if v.RiskTier != safety.RiskReadOnly || v.ApprovalPolicy == safety.PolicyHardBlock {
		return
	}
	a := s.grant("ai_verify", discovery, true, v)
	res, err := s.execute(a, discovery, s.timeout, true)
	if err != nil {
		s.refuse(raw, "ai_verify", discovery, v, err)
		return
	}
	s.logRun(raw, "ai_verify", discovery, v, a, res.ExitCode, "")
	if res.ExitCode != 0 || res.Canceled || res.TimedOut || len(res.Stdout) >= maxDiscoveryBytes {
		fmt.Println(tui.Warn("Verification inconclusive: discovery failed or its output may be truncated."))
		return
	}
	listed := map[string]bool{}
	for _, line := range strings.Split(res.Stdout, "\n") {
		if f := strings.Fields(line); len(f) > 0 {
			listed[f[0]] = true
		}
	}
	var still []string
	for _, id := range ids {
		if listed[id] {
			still = append(still, id)
		}
	}
	if len(still) == 0 {
		fmt.Println(tui.OK(fmt.Sprintf("Verified: %d/%d target(s) no longer listed by discovery.", len(ids), len(ids))))
		return
	}
	fmt.Println(tui.Warn(fmt.Sprintf("Verification: %d/%d target(s) still listed: %s", len(still), len(ids), strings.Join(still, " "))))
}
