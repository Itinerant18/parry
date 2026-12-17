package config

import (
	"errors"
	"io"
	"os"
	"path/filepath"

	"github.com/Itinerant18/parry/internal/winprivate"
)

func readUserFile(path string) ([]byte, error) { return readFile(path, false) }
func readFile(path string, secret bool) ([]byte, error) {
	if !secret {
		if err := winprivate.Directory(filepath.Dir(path), false); err != nil {
			return nil, err
		}
	}
	f, err := winprivate.Read(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, maxFileBytes+1))
	if len(data) > maxFileBytes {
		return nil, errors.New("file too large")
	}
	return data, err
}

func privateDir(path string) error                     { return winprivate.Directory(path, true) }
func checkPrivateDir(path string, _ os.FileInfo) error { return winprivate.Directory(path, false) }
func unsafeConfig(path string, _ os.FileInfo) bool {
	f, err := winprivate.Read(path)
	if err != nil {
		return true
	}
	return f.Close() != nil
}
func createPrivateTemp(dir string) (*os.File, error) { return winprivate.Temp(dir) }
