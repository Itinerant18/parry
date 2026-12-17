package config

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/Itinerant18/parry/internal/jsonobj"
)

// Credentials are a private JSON object keyed by vendor variable name.
// Never export them to the process environment (inherited by child shells).
func readCredentials(dir string) (map[string]string, error) {
	keys := make(map[string]string)
	path := filepath.Join(dir, "credentials")
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		return keys, nil
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return nil, err
	}
	if err := checkPrivate(info, true); err != nil {
		return nil, err
	}
	data, err := readFile(path, true)
	if err != nil {
		return nil, err
	}
	obj, ok := jsonobj.Parse(data)
	if !ok {
		return nil, errors.New("invalid credentials file")
	}
	for name := range obj {
		value := obj.String(name)
		if !envName.MatchString(name) || !validKey(value) {
			return nil, errors.New("invalid credential entry")
		}
		keys[name] = value
	}
	return keys, nil
}

func validKey(value string) bool {
	return value != "" && len(value) <= 8192 && !strings.ContainsFunc(value, func(r rune) bool {
		return r < '!' || r > '~'
	})
}

// Credential resolves exactly one key after the caller checks its destination.
// Exported values always win, even if the unused file is inaccessible.
func Credential(name string) (string, error) {
	if key := os.Getenv(name); key != "" {
		return key, nil
	}
	path := UserPath()
	if !filepath.IsAbs(path) {
		return "", errors.New("cannot determine the user config directory")
	}
	keys, err := readCredentials(filepath.Dir(path))
	return keys[name], err
}

// SaveSetup replaces only user settings. A blank key leaves existing
// credentials alone, including when the user chooses local or offline mode.
func SaveSetup(u User, key string) error {
	if err := u.validate(); err != nil {
		return err
	}
	path := UserPath()
	if !filepath.IsAbs(path) {
		return errors.New("cannot determine the user config directory")
	}
	dir := filepath.Dir(path)
	if err := privateDir(dir); err != nil {
		return err
	}
	if info, err := os.Lstat(path); err == nil {
		if !info.Mode().IsRegular() || !owned(info) || info.Mode().Perm()&0o022 != 0 {
			return errors.New("refusing to replace an unsafe config file")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	data, err := yaml.Marshal(u)
	if err != nil || len(data) > maxFileBytes {
		return errors.New("cannot encode user settings within the config size limit")
	}
	if key != "" {
		if u.APIKeyEnv == "" || !validKey(key) {
			return errors.New("invalid API key")
		}
		keys, err := readCredentials(dir)
		if err != nil {
			return err
		}
		keys[u.APIKeyEnv] = key
		raw, err := json.Marshal(keys)
		if err != nil || len(raw) > maxFileBytes {
			return errors.New("cannot encode credentials within the file size limit")
		}
		if err := replacePrivate(filepath.Join(dir, "credentials"), raw); err != nil {
			return err
		}
	}
	return replacePrivate(path, data)
}

// Write and close a 0600 sibling before the atomic rename. A partial write
// must never truncate the existing file or expose a key via a temporary file.
func replacePrivate(path string, data []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".parry-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(f.Name()) }()
	if err = f.Chmod(0o600); err == nil {
		_, err = f.Write(data)
	}
	if err = errors.Join(err, f.Close()); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}
