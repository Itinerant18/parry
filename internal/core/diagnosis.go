package core

import (
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

// DiagnosisKey is used only to suppress repeated suggestions. Never
// authorize or execute this representation. Drop comments and redundant
// statement separators and normalize plain, statically quoted words.
func DiagnosisKey(cmd string) string {
	file, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(cmd), "")
	if err != nil {
		return "raw:" + strings.TrimSpace(cmd)
	}
	syntax.Walk(file, func(n syntax.Node) bool {
		if w, ok := n.(*syntax.Word); ok {
			var b strings.Builder
			for _, part := range w.Parts {
				switch p := part.(type) {
				case *syntax.Lit:
					if strings.ContainsAny(p.Value, "\\*?[]{}~") {
						return true
					}
					b.WriteString(p.Value)
				case *syntax.SglQuoted:
					if p.Dollar {
						return true
					}
					b.WriteString(p.Value)
				case *syntax.DblQuoted:
					if p.Dollar {
						return true
					}
					for _, inner := range p.Parts {
						lit, ok := inner.(*syntax.Lit)
						if !ok || strings.Contains(lit.Value, "\\") {
							return true
						}
						b.WriteString(lit.Value)
					}
				default:
					return true
				}
			}
			if q, err := syntax.Quote(b.String(), syntax.LangBash); err == nil {
				w.Parts = []syntax.WordPart{&syntax.Lit{ValuePos: w.Pos(), Value: q}}
			}
			return false
		}
		return true
	})
	var b strings.Builder
	if syntax.NewPrinter(syntax.Minify(true)).Print(&b, file) != nil {
		return "raw:" + strings.TrimSpace(cmd)
	}
	return "ast:" + strings.TrimSuffix(strings.TrimSpace(b.String()), ";")
}
