package router

import (
	"os"
	"path/filepath"
	"testing"
)

func TestWindowsPath(t *testing.T) {
	a, b := t.TempDir(), t.TempDir()
	for _, p := range []string{filepath.Join(a, "Mixed.EXE"), filepath.Join(b, "batch.CmD"), filepath.Join(b, "third.bat")} {
		if err := os.WriteFile(p, nil, 0600); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", a+";"+b)
	<-current().done
	for _, word := range []string{"mixed", "MIXED.exe", "Batch", "THIRD", "git", "node", "ipconfig", "dir", "python", "Get-Location", "C:\\tools\\bin.exe", "mkdir", "RMDIR", "get-item", "Write-Output"} {
		if Preview(word+" arg").Kind != RouteShell {
			t.Error(word)
		}
	}
}

func BenchmarkNativeRouting(b *testing.B) {
	<-current().done
	for _, line := range []string{"git status", "python script.py", "node app.js", "dir .", "ipconfig /all"} {
		b.Run(line, func(b *testing.B) {
			for b.Loop() {
				if Classify(line).Kind != RouteShell {
					b.Fatal(line)
				}
			}
		})
	}
}
