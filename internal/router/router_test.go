package router

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestClassify(t *testing.T) {
	cases := []struct {
		input string
		want  RouteKind
	}{
		{"ls -la", RouteShell},
		{"cd /tmp", RouteShell},
		{"!rm -rf ./tmp", RouteShell},
		{"?list files over 10MB", RouteAI},
		{"find all containers using over 1GB of RAM and stop them", RouteAI},
		{"find . -name '*.go'", RouteShell},
		{"show me which port is using 8080", RouteAI},
		{":ro", RouteBuiltin},
		{":help", RouteBuiltin},
	}

	for _, tc := range cases {
		got := Classify(tc.input)
		if got.Kind != tc.want {
			t.Errorf("Classify(%q) = %s, want %s", tc.input, got.Kind, tc.want)
		}
	}
}

func TestRoutingPrecedenceAndPayload(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"find", "show", "testcmd"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\nexit 1\n"), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", dir)
	for _, tc := range []struct {
		raw     string
		kind    RouteKind
		payload string
	}{
		{" \t ", RouteShell, ""},
		{"  :plan  ", RouteBuiltin, ":plan"},
		{":rw", RouteBuiltin, ":rw"},
		{":undo", RouteBuiltin, ":undo"},
		{":audit", RouteBuiltin, ":audit"},
		{":quit", RouteBuiltin, ":quit"},
		{":unknown arg", RouteBuiltin, ":unknown arg"},
		{" ? :plan ", RouteAI, ":plan"},
		{"! :plan", RouteShell, ":plan"},
		{"?  testcmd   -n", RouteAI, "testcmd   -n"},
		{"!find all files", RouteShell, "find all files"},
		{"!", RouteShell, ""},
		{"?", RouteAI, ""},
		{"?? rm -rf ./build", RouteExplain, "rm -rf ./build"},
		{"??", RouteExplain, ""},
		{"find log files older than 30 days in ./logs and delete them", RouteAI, "find log files older than 30 days in ./logs and delete them"},
		{"find src docs -name x", RouteShell, "find src docs -name x"},
		{"find a b c d", RouteAI, "find a b c d"},
		{"find /var/log /tmp", RouteShell, "find /var/log /tmp"},
		{"find . -name README.md -print", RouteShell, "find . -name README.md -print"},
		{"find stuff in my code | head", RouteShell, "find stuff in my code | head"},
		{"? ?x", RouteAI, "?x"},
		{"find", RouteShell, "find"},
		{"find '/tmp/a b' -print", RouteShell, "find '/tmp/a b' -print"},
		{"find -name foo", RouteShell, "find -name foo"},
		{"find ./all", RouteShell, "find ./all"},
		{"find ALL files", RouteAI, "find ALL files"},
		{"find running containers", RouteAI, "find running containers"},
		{"find my files", RouteAI, "find my files"},
		{"./tool x", RouteShell, "./tool x"},
		{"../bin/tool", RouteShell, "../bin/tool"},
		{"~/tools/run", RouteShell, "~/tools/run"},
		{"/opt/bin/tool", RouteShell, "/opt/bin/tool"},
		{"export NAME=val", RouteShell, "export NAME=val"},
		{"source config", RouteShell, "source config"},
		{"command -v x", RouteShell, "command -v x"},
		{"testcmd --help", RouteShell, "testcmd --help"},
		{"show --help", RouteShell, "show --help"},
		{"nonexistent", RouteShell, "nonexistent"}, // single word: shell fast path, not the model
		{"list files here", RouteAI, "list files here"},
	} {
		t.Run(tc.raw, func(t *testing.T) {
			if got := Classify(tc.raw); got != (Decision{Kind: tc.kind, Payload: tc.payload}) {
				t.Fatalf("got %+v, want %s %q", got, tc.kind, tc.payload)
			}
		})
	}
}

func TestShellNeverMisroutes(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"go", "ls", "git", "head", "grep", "sleep", "make"} {
		if runtime.GOOS == "windows" {
			name += ".exe"
		}
		if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\n"), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", dir)
	shell := []string{
		// Env prefixes.
		"CGO_ENABLED=0 go build ./...", "FOO=1 ./run.sh", "A=1 B=2 make test", "a=1", "a=1 b=2",
		"GOOS=linux unknowntool build", // assignment then unknown word + flag-free: still a command line
		// Bash keywords and compound starters.
		"for f in *.go; do echo $f; done", "if true; then echo y; fi", "while read l; do :; done",
		"until false; do break; done", "case $x in a) ;; esac", "select x in a b", "time sleep 1",
		"coproc cat", "declare -a arr", "local x", "readonly X", "typeset y", "shopt -s globstar",
		"ulimit -n 4096", "dirs -v", "hash -r", "help cd", "logout now", "[[ -f x ]] && echo y",
		"(( i++ ))", "(cd /tmp && ls)", "{ ls; pwd; }", "function f { :; }",
		// Operators without spaces.
		"ls&&pwd", "echo hi;ls", "echo hi>out.txt", "cat<in.txt", "ls|head", "sleep 1&",
		// Single words: aliases, typos, Windows habits.
		"ll", "la", "cls", "cd..", "htop", "gti", "thanks",
		// Signals after an unknown word.
		"gti status | head", "frobnicate --verbose", "mytool -x arg", "deploy && echo ok",
		"run it; ls", "echo $(date)", "build `date`", "show $HOME files", "show ${HOME} files",
		// Known commands.
		"git status", "go test ./...", "grep -rn TODO .", "make test > log.txt",
	}
	for _, in := range shell {
		if got := Classify(in); got.Kind != RouteShell || got.Payload != in {
			t.Errorf("Classify(%q) = %+v, want shell", in, got)
		}
	}
	ai := []string{
		"show the 10 largest files in this directory",
		"find all files over 100MB in my home directory",
		"find log files older than 30 days in ./logs and delete them",
		"what process is listening on port 8080",
		"how much free disk space do I have",
		"list my s3 buckets, my key is AKIAIOSFODNN7EXAMPLE",
		"please install homebrew",
		"undo my last commit but keep the changes",
		"replace foo with bar in config.yaml in place",
		"save the summary > notes.txt",     // bare redirect after English is not a signal
		"show files bigger than 5 < 10 MB", // nor is <
		"price went from -5 to 10 degrees", // negative number is not a flag
		"tom & jerry episodes list",        // lone & is not a list operator
		"convert $5 to euros",              // $digit is not a variable
	}
	for _, in := range ai {
		if got := Classify(in); got.Kind != RouteAI {
			t.Errorf("Classify(%q) = %+v, want ai", in, got)
		}
	}
}

func TestPreviewNeverBlocksAndMatchesWhenReady(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "known"), []byte("#!/bin/sh\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	<-current().done
	for _, in := range []string{"known arg", "unknown words here", "x", "?? rm -rf /", ":ro"} {
		if Preview(in) != Classify(in) {
			t.Errorf("Preview(%q) = %+v, Classify = %+v", in, Preview(in), Classify(in))
		}
	}
	if got := Executables("kno"); len(got) != 1 || got[0] != "known" {
		t.Errorf("Executables = %v", got)
	}
	if got := Executables("shop"); len(got) != 1 || got[0] != "shopt" {
		t.Errorf("shell words complete too: %v", got)
	}
}

func BenchmarkClassify(b *testing.B) {
	Warm()
	<-current().done
	for _, s := range []string{"ls -la", "cd ..", "find all containers", ":plan", "show me the biggest files here"} {
		b.Run(s, func(b *testing.B) {
			for i := 0; i < b.N; i++ {
				Classify(s)
			}
		})
	}
}

func TestWindowsMuscleMemoryRoutesToShell(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	for _, s := range []string{
		"cls", "dir /s", "DIR C:\\", "ipconfig /all", "tasklist /v", "taskkill /F /PID 42",
		"findstr foo bar.txt", "systeminfo", "where python", "Get-ChildItem C:\\Users",
		"Get-Process chrome", "get-Content notes.txt", "Select-String TODO main.go", "gci src",
	} {
		if got := Classify(s); got.Kind != RouteShell || got.Payload != s {
			t.Errorf("Classify(%q) = %+v, want shell", s, got)
		}
	}
	// English that merely starts with a Windows-ish word stays with the model.
	for _, s := range []string{
		"where is the nginx config", "where are my docker volumes", "copy the logs to backup",
		"start the dev server", "set-up the database", "move old files into archive",
	} {
		if got := Classify(s); got.Kind != RouteAI {
			t.Errorf("Classify(%q) = %s, want ai", s, got.Kind)
		}
	}
	// ? still forces the model.
	if got := Classify("?ipconfig /all"); got.Kind != RouteAI {
		t.Errorf("?ipconfig = %s", got.Kind)
	}
}

func TestFileCommandsWithoutPath(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	names := strings.Fields(`md rd del erase xcopy robocopy ren mklink attrib icacls takeown fc comp compact
		expand makecab certutil fsutil chkdsk cls dir findstr where gci rni cpi clc sls fhx
		Get-Location Set-Location Push-Location Pop-Location Get-ChildItem New-Item Copy-Item Move-Item
		Rename-Item Remove-Item Clear-Content Get-Content Set-Content Add-Content Out-File Tee-Object
		Select-String Compare-Object Measure-Object Sort-Object Get-Unique Get-Acl Set-Acl Compress-Archive
		Expand-Archive Get-FileHash Get-PSDrive Get-Volume Resolve-Path Split-Path Join-Path Test-Path
		Invoke-Item Format-Hex`)
	for _, name := range names {
		for _, word := range []string{name, strings.ToLower(name), strings.ToUpper(name)} {
			line := word + " example.txt"
			want := Decision{Kind: RouteShell, Payload: line}
			if Classify(line) != want || Preview(line) != want {
				t.Errorf("misrouted %q", line)
			}
		}
	}
	for _, line := range []string{"where /r C:\\ tools.exe", "where cmd pwsh", "XCOPY.EXE a b", "bat file", "sha256sum sample", "ncdu folder", "pushd sub"} {
		if got := Classify(line); got.Kind != RouteShell {
			t.Errorf("%q: %+v", line, got)
		}
	}
	for _, line := range []string{"copy the logs", "move this file", "find all containers", "where is nginx", "Where is nginx", "set-up a database", "?Get-FileHash file"} {
		if got := Classify(line); got.Kind != RouteAI {
			t.Errorf("%q: %+v", line, got)
		}
	}
}

// A pasted multi-line block is a script for the shell, never an AI prompt,
// unless the user asks with ?.
func TestMultilineInputRoutesToShell(t *testing.T) {
	for _, in := range []string{"# build it\ngo build ./...", "show me\nbig files", "cat <<EOF\nhi\nEOF"} {
		if d := Classify(in); d.Kind != RouteShell || d.Payload != in {
			t.Errorf("%q: %+v", in, d)
		}
	}
	if d := Classify("? show me\nbig files"); d.Kind != RouteAI {
		t.Errorf("? prefix: %+v", d)
	}
	if d := Classify("show me big files"); d.Kind != RouteAI {
		t.Errorf("single line English: %+v", d)
	}
}

// Batch 2 (#13): comments and the PowerShell call operator are shell;
// help and kill followed by English are requests for the AI.
func TestShellSyntaxAndEnglishCollisions(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want RouteKind
	}{
		{`& .\script.ps1`, RouteShell},
		{`& "C:\Program Files\x\y.exe" -v`, RouteShell},
		{"# comment", RouteShell},
		{"# list the files here", RouteShell},
		{"help cd", RouteShell},
		{"help -d test", RouteShell},
		{"help me find large files", RouteAI},
		{"help with git rebase", RouteAI},
		{"kill -9 1234", RouteShell},
		{"kill 1234", RouteShell},
		{"kill %1", RouteShell},
		{"kill $pid", RouteShell},
		{"kill the process on port 3000", RouteAI},
	} {
		if d := Classify(tc.in); d.Kind != tc.want {
			t.Errorf("%q routed %s, want %s", tc.in, d.Kind, tc.want)
		}
	}
}
