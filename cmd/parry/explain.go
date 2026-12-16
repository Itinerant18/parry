package main

import (
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"mvdan.cc/sh/v3/syntax"

	"github.com/Itinerant18/parry/internal/safety"
	"github.com/Itinerant18/parry/internal/tui"
)

// subcommandTools take a verb as their first non-flag argument.
var subcommandTools = map[string]bool{
	"git": true, "docker": true, "podman": true, "kubectl": true, "go": true, "npm": true,
	"cargo": true, "brew": true, "apt": true, "systemctl": true, "helm": true, "terraform": true,
}

var operatorMeaning = map[string]string{
	"|":  "Pipe stdout into the next command",
	"|&": "Pipe stdout and stderr into the next command",
	"&&": "Run the next command only if this one succeeds",
	"||": "Run the next command only if this one fails",
}

type explainRow struct {
	pos  uint
	text string
}

// explain annotates a pasted command without executing it. Flags are
// grounded in the binary's own --help output where a sandboxed, READ_ONLY
// help probe is possible; everything else is labeled [unverified]. No model
// is involved, so nothing here can hallucinate a flag meaning.
func (s *session) explain(cmd string) {
	cmd = strings.TrimSpace(cmd)
	if cmd == "" {
		fmt.Println("Usage: ?? <command>")
		return
	}
	v := s.analyze(cmd, s.readOnly)
	lines := []string{tui.Bold("Explain:") + " " + shown(cmd), tui.Dim("Explain only. Nothing was executed.")}
	f, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(cmd), "")
	if err != nil {
		lines = append(lines, tui.Warn("Parse error: "+tui.Sanitize(err.Error())))
	} else {
		var rows []explainRow
		var notes []string
		syntax.Walk(f, func(node syntax.Node) bool {
			switch n := node.(type) {
			case *syntax.CallExpr:
				r, note := s.explainCall(cmd, n)
				rows = append(rows, r...)
				if note != "" && !slices.Contains(notes, note) {
					notes = append(notes, note)
				}
			case *syntax.BinaryCmd:
				op := n.Op.String()
				meaning, ok := operatorMeaning[op]
				if !ok {
					meaning = "Chain commands"
				}
				rows = append(rows, explainRow{n.OpPos.Offset(), row(op, "operator", meaning)})
			case *syntax.Redirect:
				target := ""
				if n.Word != nil {
					target = " " + source(cmd, n.Word)
				}
				rows = append(rows, explainRow{n.OpPos.Offset(), row(n.Op.String()+target, "redirect", "Redirect a file descriptor")})
			case *syntax.CmdSubst:
				rows = append(rows, explainRow{n.Left.Offset(), row("$(…)", "substitution", "Run a nested command and insert its output")})
			case *syntax.ProcSubst:
				rows = append(rows, explainRow{n.OpPos.Offset(), row("<(…)", "substitution", "Expose a nested command's output as a file")})
			}
			return true
		})
		// Walk visits operators before their operands; source order reads better.
		sort.SliceStable(rows, func(i, j int) bool { return rows[i].pos < rows[j].pos })
		lines = append(lines, "")
		for _, r := range rows {
			lines = append(lines, r.text)
		}
		for _, n := range notes {
			lines = append(lines, tui.Dim("  "+n))
		}
	}
	head := fmt.Sprintf("%s policy=%s", tui.Badge(v.RiskTier), v.ApprovalPolicy)
	if len(v.DetectedHazards) > 0 {
		head += fmt.Sprintf(" · hazards=%v", v.DetectedHazards)
	}
	lines = append(lines, "", head)
	for _, r := range v.Reasons {
		lines = append(lines, tui.Dim("  ! "+tui.Sanitize(r)))
	}
	fmt.Print(tui.Card(v.RiskTier, lines...))
	s.logAudit(cmd, "explain", cmd, v, false, -1, "")
}

func row(token, role, meaning string) string {
	return fmt.Sprintf("  %s %s %s", tui.Bold(fmt.Sprintf("%-14s", tui.Sanitize(token))), tui.Dim(fmt.Sprintf("%-14s", "("+role+")")), meaning)
}

func source(cmd string, n syntax.Node) string {
	start, end := n.Pos().Offset(), n.End().Offset()
	if start > end || int(end) > len(cmd) {
		return ""
	}
	return cmd[start:end]
}

func (s *session) explainCall(cmd string, call *syntax.CallExpr) ([]explainRow, string) {
	var rows []explainRow
	for _, a := range call.Assigns {
		rows = append(rows, explainRow{a.Pos().Offset(), row(source(cmd, a), "env", "Set an environment variable for this command")})
	}
	if len(call.Args) == 0 {
		return rows, ""
	}
	binWord := source(cmd, call.Args[0])
	// Look up and probe the literal word: basename-ing "./deploy.sh" would
	// resolve (and run) some other deploy.sh from PATH.
	bin := strings.TrimPrefix(binWord, `\`)
	where := "Not on PATH (shell builtin, alias, function or missing)"
	switch {
	case strings.Contains(bin, "/"):
		where = "Path-qualified program " + filepath.Clean(bin) + " (never probed)"
	case s.lookPath != nil:
		if p, err := s.lookPath(bin); err == nil {
			where = "Program at " + p
		}
	}
	rows = append(rows, explainRow{call.Args[0].Pos().Offset(), row(binWord, "binary", where)})
	help, skip := s.helpText(bin)
	note := ""
	if skip != "" {
		note = fmt.Sprintf("%s: flags unverified (%s)", bin, skip)
	}
	sawSub := false
	for _, w := range call.Args[1:] {
		text := source(cmd, w)
		pos := w.Pos().Offset()
		switch {
		case strings.HasPrefix(text, "-") && text != "-" && text != "--":
			for _, flag := range splitFlag(text) {
				label := flag
				if flag != text {
					label = flag + " (" + text + ")"
				}
				meaning := tui.Warn("[unverified]")
				if line := helpLine(help, flag); line != "" {
					meaning = line
				}
				rows = append(rows, explainRow{pos, row(label, "flag", meaning)})
			}
		case subcommandTools[bin] && !sawSub:
			sawSub = true
			meaning := tui.Warn("[unverified]")
			if line := helpLine(help, text); line != "" {
				meaning = line
			}
			rows = append(rows, explainRow{pos, row(text, "subcommand", meaning)})
		default:
			rows = append(rows, explainRow{pos, row(text, "argument", "")})
		}
	}
	return rows, note
}

// splitFlag expands bundled short flags (-rf -> -r, -f) and drops values
// from long flags (--color=auto -> --color).
func splitFlag(text string) []string {
	if strings.HasPrefix(text, "--") {
		name, _, _ := strings.Cut(text, "=")
		return []string{name}
	}
	if len(text) > 2 {
		var out []string
		for _, r := range text[1:] {
			out = append(out, "-"+string(r))
		}
		return out
	}
	return []string{text}
}

// helpLine returns the first help line naming flag as a whole token.
func helpLine(help, flag string) string {
	if help == "" || flag == "" {
		return ""
	}
	re, err := regexp.Compile(`(^|[\s,\[(])` + regexp.QuoteMeta(flag) + `($|[\s,=\[\]<)|.])`)
	if err != nil {
		return ""
	}
	// Prefer the defining line (the flag leads the line, maybe after its
	// short/long twin, as in "-a, --all"); fall back to any mention.
	lines := strings.Split(help, "\n")
	defines := func(line string) bool {
		fields := strings.Fields(line)
		for i := 0; i < len(fields) && i < 2; i++ {
			if re.MatchString(fields[i]) {
				return true
			}
		}
		return false
	}
	for _, match := range []func(string) bool{defines, re.MatchString} {
		for _, line := range lines {
			if match(line) {
				line = strings.Join(strings.Fields(tui.Sanitize(line)), " ")
				if r := []rune(line); len(r) > 72 {
					line = string(r[:71]) + "…"
				}
				return line
			}
		}
	}
	return ""
}

// helpText runs `<bin> --help` only when that exact probe is READ_ONLY under
// the AST policy, the binary resolves on PATH, and a kernel sandbox exists.
// It goes through the same single-use approval path as every other launch.
// It returns the help text, or why grounding was skipped.
func (s *session) helpText(bin string) (string, string) {
	if text, ok := s.help[bin]; ok {
		return text, ""
	}
	switch {
	case strings.Contains(bin, "/") || bin == "":
		return "", "path-qualified binaries are never probed"
	case s.planOnly:
		return "", "help probes are skipped in :plan"
	case !s.hasSandbox:
		return "", "no OS kernel sandbox for the help probe"
	case s.guarded && agentNetwork(bin):
		return "", "guard skips network client help probes"
	case s.lookPath == nil:
		return "", "PATH lookup unavailable"
	}
	if _, err := s.lookPath(bin); err != nil {
		return "", "not found on PATH"
	}
	q, err := syntax.Quote(bin, syntax.LangBash)
	if err != nil {
		return "", "unquotable name"
	}
	probe := q + " --help"
	// Built-in rules only: a configured read-only tool is never probed.
	v := safety.Analyze(probe, true)
	if v.RiskTier != safety.RiskReadOnly || v.ApprovalPolicy == safety.PolicyHardBlock {
		return "", "its --help probe is " + string(v.RiskTier) + " under AST policy"
	}
	if err := s.refreshPolicy(); err != nil {
		return "", err.Error()
	}
	a := s.grant("explain_help", probe, true, v)
	res, err := s.execute(a, probe, time.Second, true)
	if err != nil {
		return "", err.Error()
	}
	s.logRun(probe, "explain_help", probe, v, a, res.ExitCode, "")
	if res.TimedOut {
		return "", "help probe timed out"
	}
	text := res.Stdout + "\n" + res.Stderr
	if s.help == nil {
		s.help = map[string]string{}
	}
	s.help[bin] = text
	return text, ""
}
