//go:build unix

package core

import (
	"errors"
	"fmt"
	"github.com/Itinerant18/parry/internal/audit"
	"github.com/Itinerant18/parry/internal/safety"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestImpactBounds(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"a.log", "b.log", ".private.log", "two words"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("private contents"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(filepath.Join(dir, "out"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("a.log", filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		cmd          string
		n            int
		action, name string
	}{
		{"rm *.log", 2, "remove", "a.log"},
		{"rm -f *.absent", 0, "", ""},
		{"rm '*.absent'", 1, "remove", "*.absent"},
		{"touch 'two words' 'two words'", 1, "touch", "two words"},
		{"mkdir new", 1, "create directory", "new"},
		{"rm link", 1, "remove", "link"},
		{"chmod 600 a.log b.log", 2, "change mode", "a.log"},
		{"chown user a.log", 1, "change owner", "a.log"},
		{"cp a.log b.log", 1, "write destination", "b.log"},
		{"cp *.log out/", 2, "write destination", "out/a.log"},
		{"mv a.log b.log", 2, "move from", "a.log"},
		{"printf hi >> a.log", 1, "append or create", "a.log"},
		{"echo hi > result", 1, "overwrite or create", "result"},
		{"docker stop 123456abcdef abcdef123456", 2, "docker stop", "123456abcdef"},
		{"kill 123 456", 2, "signal", "123"},
	} {
		p := Preview(dir, tc.cmd)
		if p.Status != "bounded" || p.Count == nil || *p.Count != tc.n || len(p.Items) != tc.n {
			t.Errorf("%s: %+v", tc.cmd, p)
			continue
		}
		if tc.n > 0 && (p.Items[0].Action != tc.action || p.Items[0].Target != tc.name) {
			t.Errorf("%s: %+v", tc.cmd, p)
		}
	}
	for _, cmd := range []string{"rm -rf out", "mkdir -p a/b", "touch link", "cp -R out other", "touch $name", "touch $(id)", "kill 0", "kill -1", "docker stop <targets>", "echo hi; touch file", "sh -c 'touch x'", "git clean -fd", "cp *.missing dst", "touch -t 12345678 out"} {
		p := Preview(dir, cmd)
		if p.Count != nil || p.Status == "bounded" || p.Reason == "" || (p.Status == "unknown" && !p.Escalate) {
			t.Errorf("%s: %+v", cmd, p)
		}
	}
	if Preview(dir, "git clean -fd").Hint != "git clean -nd" || Preview(dir, "git clean -fd > log").Hint != "" {
		t.Fatal("hint escaped allowlist")
	}
	if _, err := os.Stat(filepath.Join(dir, "result")); !os.IsNotExist(err) {
		t.Fatal("preview wrote output")
	}
}

func TestImpactBoundDestination(t *testing.T) {
	g := Gate{Guarded: true, CWD: t.TempDir(), Logger: &audit.Logger{Path: filepath.Join(t.TempDir(), "log")}}
	for _, d := range []string{"src", "dst"} {
		if err := os.Mkdir(filepath.Join(g.CWD, d), 0700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(g.CWD, "src", "sample"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	cmd := "cp src/sample dst"
	a := g.Bind("shell", cmd, false, safety.Analyze(cmd, false), time.Now())
	p := a.Impact()
	if len(p.Items) != 1 || p.Items[0].Target != "dst/sample" || p.Items[0].State != "missing" {
		t.Fatal(p)
	}
	p.Items[0].Target = "other"
	*p.Count = 0
	if a.Impact().Items[0].Target == "other" || *a.Impact().Count != 1 {
		t.Fatal("caller changed reviewed snapshot")
	}
	if err := os.WriteFile(filepath.Join(g.CWD, "dst", "sample"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := g.Consume(a, cmd, time.Now()); !errors.Is(err, ErrApprovalBinding) {
		t.Fatalf("destination drift: %v", err)
	}
}

func TestImpactLimitAndGlobOptions(t *testing.T) {
	dir := t.TempDir()
	for i := range 130 {
		if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("%03d.tmp", i)), nil, 0600); err != nil {
			t.Fatal(err)
		}
	}
	if p := Preview(dir, "touch *.tmp"); p.Status != Unavailable || p.Count != nil {
		t.Fatal(p)
	}
	p := Preview(dir, "touch 00?.tmp")
	if !p.Escalate || p.Count == nil || *p.Count != 10 || len(p.Items) != PreviewLimit {
		t.Fatal(p)
	}
	if err := os.WriteFile(filepath.Join(dir, "-rf.danger"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	if p := Preview(dir, "rm *.danger"); p.Status != Unavailable {
		t.Fatal("option-like match", p)
	}
	if p := Preview(dir, "rm -- *.danger"); p.Status != "bounded" {
		t.Fatal(p)
	}
	if p := Preview(dir, "touch 'TOKEN=private-test'"); len(p.Items) != 1 || strings.Contains(p.Items[0].Target, "private-test") {
		t.Fatal(p)
	}
}

func TestFileToolPreviews(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"a.txt", "b.txt", "archive.tgz"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("original"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(filepath.Join(dir, "out"), 0700); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		cmd, action, targets string
	}{
		{"ln a.txt hard", "create link", "hard"},
		{"ln -s ../missing 'link name'", "create link", "link name"},
		{"ln -sf a.txt out/", "create link", "out/a.txt"},
		{"chgrp staff a.txt b.txt", "change group", "a.txt,b.txt"},
		{"truncate -s 0 a.txt", "truncate", "a.txt"},
		{"truncate --size=+1K *.txt", "truncate", "a.txt,b.txt"},
		{"truncate -s0 -- -file", "truncate", "-file"},
		{"shred -uvz -n 2 a.txt", "shred", "a.txt"},
		{"tee a.txt b.txt", "overwrite or create", "a.txt,b.txt"},
		{"printf hello | tee -a a.txt b.txt", "append or create", "a.txt,b.txt"},
		{"tee -a log < a.txt > copy", "append or create", "log,copy"},
		{"install -m 0644 -o user -g staff a.txt out", "write destination", "out/a.txt"},
		{"sed -i 's/x/y/g' a.txt", "edit in place", "a.txt"},
		{"sed -i '' -e 's#x#y#' *.txt", "edit in place", "a.txt,b.txt"},
		{"sed -i.bak 's/x/y/' a.txt", "edit in place", "a.txt,a.txt.bak"},
		{"sed --in-place=.save 's/x/y/' a.txt", "edit in place", "a.txt,a.txt.save"},
		{"tar -czf out/files.tgz *.txt", "create archive", "out/files.tgz"},
		{"tar cf files.tar -C out .", "create archive", "files.tar"},
		{"tar --create --file=files.tar a.txt", "create archive", "files.tar"},
		{"gzip a.txt", "write destination", "a.txt.gz,a.txt"},
		{"gzip -k a.txt", "write destination", "a.txt.gz"},
		{"gunzip archive.tgz", "write destination", "archive.tar,archive.tgz"},
		{"gzip -dk a.txt.gz", "write destination", "a.txt"},
		{"gzip -c a.txt > packed.gz", "overwrite or create", "packed.gz"},
	} {
		t.Run(tc.cmd, func(t *testing.T) {
			p := Preview(dir, tc.cmd)
			want := strings.Split(tc.targets, ",")
			if p.Status != "bounded" || p.Count == nil || *p.Count != len(want) || len(p.Items) != len(want) || p.Items[0].Action != tc.action {
				t.Fatal(p)
			}
			for i, item := range p.Items {
				if item.Target != want[i] {
					t.Fatalf("want %v, got %+v", want, p)
				}
			}
		})
	}
	for _, tc := range []struct{ cmd, target string }{
		{"rsync -av --delete src/ out/", "out/"},
		{"rsync -a src/ host:/backup", "host:/backup"},
		{"tar -xzf archive.tgz -C out", "out"},
		{"tar --extract --file archive.tgz --directory=out", "out"},
		{"tar xf archive.tar", "."},
		{"unzip -o archive.zip -d out", "out"},
		{"unzip archive.zip", "."},
		{"install -d out/new", "out/new"},
		{"chgrp -R staff out", "out"},
	} {
		p := Preview(dir, tc.cmd)
		if p.Count != nil || p.Status != "unknown" || !p.Escalate || len(p.Items) != 1 || p.Items[0].Target != tc.target || p.Reason == "" {
			t.Errorf("%s: %+v", tc.cmd, p)
		}
	}
	for _, cmd := range []string{
		"ln -s $src link", "truncate -s 0 $path", "shred --bad f", "exec tee a.txt",
		"touch hidden | tee a.txt", "echo hi > hidden | tee a.txt", "echo $(id) | tee x",
		"install --strip-program=foo src dest", "sed -i -f script a.txt", "sed -i 's/x/y/w other' a.txt",
		"rsync --log-file=other src dst", "tar -czf $archive a.txt", "tar -xf a -C out -C sub",
		"tar --remove-files -cf out.tar a.txt", "unzip a.zip -d $dir", "gzip -S custom a.txt",
	} {
		if p := Preview(dir, cmd); p.Status == "bounded" || p.Count != nil {
			t.Errorf("overconfident %s: %+v", cmd, p)
		}
	}
	if data, err := os.ReadFile(filepath.Join(dir, "a.txt")); err != nil || string(data) != "original" {
		t.Fatal("preview changed input")
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 4 {
		t.Fatal("preview created files", entries, err)
	}
}

func TestDerivedFileTargetsBoundToReview(t *testing.T) {
	for _, tc := range []struct{ cmd, target string }{
		{"ln -s src dst", "dst/src"}, {"install -m 0755 src dst", "dst/src"},
		{"sed -i.bak 's/x/y/' src", "src.bak"}, {"gzip src", "src.gz"},
		{"tar -cf files.tar src", "files.tar"}, {"echo data | tee log", "log"},
	} {
		dir := t.TempDir()
		if err := os.Mkdir(filepath.Join(dir, "dst"), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "src"), nil, 0600); err != nil {
			t.Fatal(err)
		}
		s := snapshotLaunch(dir, tc.cmd, true, true)
		if !s.matches(dir) {
			t.Fatal(tc.cmd, "initial snapshot invalid")
		}
		if err := os.WriteFile(filepath.Join(dir, tc.target), nil, 0600); err != nil {
			t.Fatal(err)
		}
		if s.matches(dir) {
			t.Errorf("%s accepted changed %s", tc.cmd, tc.target)
		}
	}
}
