//go:build unix

package shell

import (
	"os"
	"os/exec"
)

func Path() string {
	if path := os.Getenv("SHELL"); path != "" {
		return path
	}
	return "/bin/sh"
}

func Name() string { return Path() }

func Command(path, command, cwd string) *exec.Cmd {
	c := exec.Command(path, "-c", command)
	c.Dir = cwd
	return c
}
