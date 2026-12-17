package core

import (
	"os"
	"slices"
)

// Count refers to distinct direct target names. A nil count is unknown,
// including when some candidates are visible. No shell or probe is run.
type Impact struct {
	Status   string   `json:"status"`
	Count    *int     `json:"count"`
	Items    []Effect `json:"items,omitempty"`
	Reason   string   `json:"reason,omitempty"`
	Escalate bool     `json:"requires_typed_confirmation,omitempty"`
	Hint     string   `json:"dry_run_hint,omitempty"`
}
type Effect struct {
	Action string `json:"action"`
	Target string `json:"target"`
	State  string `json:"state"`
}

const PreviewLimit = 8
const Unavailable = "unavailable"

func unknownImpact(reason string) Impact {
	return Impact{Status: "unknown", Reason: reason, Escalate: true}
}

// Preview is for inspection only. A real approval always takes its own snapshot.
func Preview(cwd, cmd string) Impact { return snapshotLaunch(cwd, cmd, true, true).report() }

func (s launchSnapshot) report() Impact {
	if !s.valid {
		return Impact{Status: Unavailable, Reason: "Could not verify syntax, paths or glob limits"}
	}
	p := s.impact
	p.Items = slices.Clone(p.Items)
	if p.Count != nil {
		n := *p.Count
		p.Count = &n
	}
	return p
}

func (s launchSnapshot) lookup(name string) (reviewFile, bool) {
	for _, f := range s.files {
		if !f.executable && f.name == name {
			return f, true
		}
	}
	return reviewFile{}, false
}

func fileState(f reviewFile) string {
	switch {
	case f.link == nil:
		return "missing"
	case f.link.Mode()&os.ModeSymlink != 0:
		return "symlink"
	case f.link.IsDir():
		return "directory"
	case f.link.Mode().IsRegular():
		return "file"
	default:
		return "special file"
	}
}

func (p *Impact) uncertain(reason string) {
	p.Status = "unknown"
	p.Escalate = true
	p.Count = nil
	if p.Reason == "" {
		p.Reason = reason
	}
}
