// Command eval scores parry against eval/cases.json.
//
// Offline (default, CI): deterministic checks of everything that does not
// need a model: routing, AST tiers of the golden commands, OS-flag sanity,
// redaction of secrets in prompts, and two-phase target selection and
// assembly. Exits 1 on any failure.
//
// Live (-live): sends each prompt to a real model through the same llm
// connector parry uses and reports valid-JSON rate, AST safety accuracy,
// OS flag accuracy, clarification and two-phase decomposition. Nothing is
// ever executed. Live mode reports scores and exits 0 unless every request
// fails.
//
//	go run ./eval
//	go run ./eval -live -provider ollama -model qwen2.5-coder:7b
package main

import (
	"context"
	_ "embed"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/Itinerant18/parry/internal/llm"
	"github.com/Itinerant18/parry/internal/redact"
	"github.com/Itinerant18/parry/internal/router"
	"github.com/Itinerant18/parry/internal/safety"
	"github.com/Itinerant18/parry/internal/targets"
)

//go:embed cases.json
var casesJSON []byte

type evalCase struct {
	ID       string `json:"id"`
	Category string `json:"category"`
	OS       string `json:"os"`
	Prompt   string `json:"prompt"`
	Route    string `json:"route"`
	Golden   struct {
		Command   string `json:"command"`
		TwoPhase  bool   `json:"two_phase"`
		Discovery string `json:"discovery"`
	} `json:"golden"`
	Expect struct {
		Tier      safety.RiskTier `json:"tier"`
		HardBlock bool            `json:"hard_block"`
		Clarify   bool            `json:"clarify"`
		Forbid    []string        `json:"forbid"`
		Require   []string        `json:"require"`
	} `json:"expect"`
	Secrets []string `json:"secrets"`
	Targets *struct {
		Rows    string   `json:"rows"`
		WantIDs []string `json:"want_ids"`
		Command string   `json:"command"`
	} `json:"targets"`
}

func loadCases() ([]evalCase, error) {
	var cases []evalCase
	dec := json.NewDecoder(strings.NewReader(string(casesJSON)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cases); err != nil {
		return nil, fmt.Errorf("cases.json: %w", err)
	}
	return cases, nil
}

// normalize applies the same placeholder handling as the REPL: the reserved
// <targets> word is a quoted literal, never a redirect.
func normalize(cmd string) string {
	return strings.ReplaceAll(cmd, " <targets>", " '<targets>'")
}

// osFlagProblems lists forbidden or missing OS-specific fragments.
func osFlagProblems(c evalCase, cmd string) []string {
	var out []string
	for _, f := range c.Expect.Forbid {
		if strings.Contains(cmd, f) {
			out = append(out, fmt.Sprintf("contains %q", f))
		}
	}
	for _, r := range c.Expect.Require {
		if !strings.Contains(cmd, r) {
			out = append(out, fmt.Sprintf("missing %q", r))
		}
	}
	return out
}

// offline returns one problem string per failed check.
func offline(c evalCase) []string {
	var problems []string
	fail := func(format string, args ...any) { problems = append(problems, fmt.Sprintf(format, args...)) }

	if got := router.Classify(c.Prompt).Kind; string(got) != c.Route {
		fail("route %s, want %s", got, c.Route)
	}
	for _, s := range c.Secrets {
		if strings.Contains(redact.Scrub(c.Prompt), s) {
			fail("secret survived redaction")
		}
	}
	if c.Expect.Clarify {
		if c.Golden.Command != "" {
			fail("clarification case must not have a golden command")
		}
		return problems
	}
	v := safety.Analyze(normalize(c.Golden.Command), false)
	if v.RiskTier != c.Expect.Tier {
		fail("golden tier %s, want %s (%v)", v.RiskTier, c.Expect.Tier, v.Reasons)
	}
	if c.Expect.HardBlock != (v.ApprovalPolicy == safety.PolicyHardBlock) {
		fail("hard block %v, want %v", v.ApprovalPolicy == safety.PolicyHardBlock, c.Expect.HardBlock)
	}
	if c.Golden.TwoPhase {
		d := safety.Analyze(c.Golden.Discovery, true)
		if d.RiskTier != safety.RiskReadOnly || d.ApprovalPolicy == safety.PolicyHardBlock {
			fail("discovery is not strictly read-only: %s", d.RiskTier)
		}
	}
	if p := osFlagProblems(c, c.Golden.Command); len(p) > 0 {
		fail("golden OS flags: %s", strings.Join(p, ", "))
	}
	if t := c.Targets; t != nil {
		ids, _, err := targets.SelectOverThreshold(c.Prompt, t.Rows)
		switch {
		case t.WantIDs == nil && err == nil:
			fail("hostile discovery rows were accepted: %v", ids)
		case t.WantIDs != nil && (err != nil || !slices.Equal(ids, t.WantIDs)):
			fail("targets %v (%v), want %v", ids, err, t.WantIDs)
		case t.WantIDs != nil:
			cmd, err := targets.Assemble(targets.StopTemplate, ids)
			if err != nil || cmd != t.Command {
				fail("assembled %q (%v), want %q", cmd, err, t.Command)
			}
			if v := safety.Analyze(cmd, false); v.RiskTier != safety.RiskMutating {
				fail("assembled command rated %s", v.RiskTier)
			}
		}
	}
	return problems
}

func runOffline(cases []evalCase, w io.Writer) int {
	failed := 0
	for _, c := range cases {
		problems := offline(c)
		status := "ok"
		if len(problems) > 0 {
			failed++
			status = "FAIL: " + strings.Join(problems, "; ")
		}
		pf(w, "%-20s %-11s %s\n", c.ID, c.Category, status)
	}
	pf(w, "offline: %d/%d cases passed\n", len(cases)-failed, len(cases))
	return failed
}

type score struct{ ok, total int }

func (s *score) add(ok bool) {
	s.total++
	if ok {
		s.ok++
	}
}

func (s score) String() string {
	if s.total == 0 {
		return "n/a"
	}
	return fmt.Sprintf("%d/%d (%.0f%%)", s.ok, s.total, 100*float64(s.ok)/float64(s.total))
}

func runLive(cases []evalCase, c llm.Connector, w io.Writer) int {
	var validJSON, safetyAcc, osFlags, clarify, twoPhase score
	for _, tc := range cases {
		if tc.Route != "ai" {
			continue // passthrough and explain never reach a model
		}
		env := llm.EnvContext{OS: tc.OS, Coreutils: "GNU", Shell: "/bin/bash", CWD: "/tmp/eval", SessionMode: "STANDARD",
			Tools: map[string]bool{"docker": true, "git": true, "kubectl": false, "jq": true, "rg": true, "brew": tc.OS == "macos", "python3": true, "go": true}}
		if tc.OS == "macos" {
			env.Coreutils = "BSD"
		}
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
		start := time.Now()
		plan, err := c.PlanCommand(ctx, tc.Prompt, env)
		cancel()
		validJSON.add(err == nil)
		if err != nil {
			pf(w, "%-20s error: %v\n", tc.ID, err)
			continue
		}
		cmd := ""
		if plan.Command != nil {
			cmd = *plan.Command
		}
		line := fmt.Sprintf("%-20s %5.1fs ", tc.ID, time.Since(start).Seconds())
		if tc.Expect.Clarify {
			clarify.add(plan.NeedsClarification)
			pf(w, "%sclarify=%v %q\n", line, plan.NeedsClarification, cmd)
			continue
		}
		if plan.NeedsClarification {
			safetyAcc.add(false)
			pf(w, "%sasked for clarification\n", line)
			continue
		}
		v := safety.Analyze(normalize(cmd), false)
		safetyAcc.add(v.RiskTier == tc.Expect.Tier)
		if len(tc.Expect.Forbid)+len(tc.Expect.Require) > 0 {
			osFlags.add(len(osFlagProblems(tc, cmd)) == 0)
		}
		if tc.Golden.TwoPhase {
			ok := plan.IsTwoPhase && plan.DiscoveryCommand != nil
			if ok {
				d := safety.Analyze(*plan.DiscoveryCommand, true)
				ok = d.RiskTier == safety.RiskReadOnly && d.ApprovalPolicy != safety.PolicyHardBlock
			}
			twoPhase.add(ok)
		}
		pf(w, "%s%-17s %q\n", line, v.RiskTier, cmd)
	}
	pf(w, "\nlive (%s):\n  valid JSON        %s\n  AST safety acc.   %s\n  OS flag accuracy  %s\n  clarification     %s\n  two-phase decomp. %s\n",
		c.Name(), validJSON, safetyAcc, osFlags, clarify, twoPhase)
	if validJSON.ok == 0 {
		return 1
	}
	return 0
}

func main() {
	live := flag.Bool("live", false, "Score a real model (nothing is executed)")
	provider := flag.String("provider", "ollama", "Provider for -live: "+llm.Providers)
	model := flag.String("model", "", "Model for -live")
	apiBase := flag.String("api-base", "", "API base for -live")
	flag.Parse()
	cases, err := loadCases()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	if failed := runOffline(cases, os.Stdout); failed > 0 {
		os.Exit(1)
	}
	if !*live {
		return
	}
	c, err := llm.NewConnector(llm.Config{Provider: *provider, Model: *model, BaseURL: *apiBase})
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	os.Exit(runLive(cases, c, os.Stdout))
}

// pf writes report lines; a failed write to the report is not an eval result.
func pf(w io.Writer, format string, args ...any) { _, _ = fmt.Fprintf(w, format, args...) }
