package core

import (
	"os"
	"path/filepath"
	"testing"
)

func TestNativeImpact(t *testing.T) {
	cwd := t.TempDir()
	if p := Preview(cwd, `Remove-Item \\server\share\target`); p.Status != Unavailable {
		t.Fatal("unsafe network lookup", p)
	}
	for _, tc := range []struct{ cmd, target string }{
		{"rm -rf temp", "temp"}, {"Remove-Item -LiteralPath 'two words' -Force", "two words"}, {"md nested\\child", "nested\\child"}, {"echo hello > marker", "marker"}, {"Copy-Item src -Destination dst", "dst"},
		{"Copy-Item -Destination dest -LiteralPath src", "dest"}, {"Set-Content file data", "file"},
	} {
		p := Preview(cwd, tc.cmd)
		if len(p.Items) != 1 || p.Items[0].Target != tc.target || p.Items[0].State != "missing" {
			t.Errorf("%s: %+v", tc.cmd, p)
		}
	}
	for _, cmd := range []string{"Remove-Item *.txt", "Remove-Item $x", "echo $(New-Item x) > out"} {
		if p := Preview(cwd, cmd); p.Count != nil || !p.Escalate {
			t.Fatal(cmd, p)
		}
	}
}

func TestWindowsReviewBindsFileIdentity(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "target")
	cmd := "Remove-Item target"
	missing := snapshotLaunch(dir, cmd, true, true)
	if !missing.matches(dir) {
		t.Fatal("initial review failed")
	}
	if err := os.WriteFile(f, []byte("a"), 0600); err != nil {
		t.Fatal(err)
	}
	if missing.matches(dir) {
		t.Fatal("accepted new file")
	}
	before := snapshotLaunch(dir, cmd, true, true)
	info, err := os.Stat(f)
	if err != nil || !before.matches(dir) {
		t.Fatal("file review failed", err)
	}
	if err = os.Rename(f, f+".old"); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(f, []byte("b"), 0600); err != nil {
		t.Fatal(err)
	}
	if err = os.Chtimes(f, info.ModTime(), info.ModTime()); err != nil {
		t.Fatal(err)
	}
	if before.matches(dir) {
		t.Fatal("accepted equal-size replacement")
	}
	again := snapshotLaunch(dir, cmd, true, true)
	t.Setenv("PARRY_REVIEW_TEST", "changed")
	if again.matches(dir) {
		t.Fatal("environment change missed")
	}
}
