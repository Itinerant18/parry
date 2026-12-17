//go:build !windows && !darwin && !(linux && (amd64 || arm64))

package tui

// drainInput is a no-op where parry has no supported terminal backend.
func drainInput() {}
