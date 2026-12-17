package config

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

func TestWindowsSetupACL(t *testing.T) {
	for _, target := range []string{"config.yaml", "credentials", "directory"} {
		t.Run(target, func(t *testing.T) {
			path := env(t)
			dir := filepath.Dir(path)
			key := strings.Repeat("x", 32)
			u := User{Provider: "openai", APIKeyEnv: "PARRY_TEST_KEY"}
			t.Setenv(u.APIKeyEnv, "")
			if err := SaveSetup(u, key); err != nil {
				t.Fatal(err)
			}
			account, err := windows.GetCurrentProcessToken().GetTokenUser()
			if err != nil {
				t.Fatal(err)
			}
			for _, created := range []string{dir, path, filepath.Join(dir, "credentials")} {
				info, e := windows.GetNamedSecurityInfo(created, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
				if e != nil {
					t.Fatal(e)
				}
				owner, _, e := info.Owner()
				if e != nil || owner == nil || !owner.Equals(account.User.Sid) {
					t.Fatalf("incorrect owner for %s: %v", created, e)
				}
			}
			data, err := os.ReadFile(path)
			if err != nil || bytes.Contains(data, []byte(key)) {
				t.Fatal("unsafe config", err)
			}
			if _, err = LoadUser(); err != nil {
				t.Fatal(err)
			}
			if actual, err := Credential(u.APIKeyEnv); err != nil || actual != key {
				t.Fatal("could not read private credential", err)
			}
			name := filepath.Join(dir, target)
			if target == "directory" {
				name = dir
			}
			sd, err := windows.SecurityDescriptorFromString("D:P(A;;FA;;;WD)")
			if err != nil {
				t.Fatal(err)
			}
			acl, _, err := sd.DACL()
			if err != nil {
				t.Fatal(err)
			}
			if err = windows.SetNamedSecurityInfo(name, windows.SE_FILE_OBJECT, windows.PROTECTED_DACL_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION, nil, nil, acl, nil); err != nil {
				t.Fatal(err)
			}
			if target == "config.yaml" {
				if _, err := LoadUser(); err == nil {
					t.Fatal("trusted public config")
				}
			} else if _, err := Credential(u.APIKeyEnv); err == nil {
				t.Fatal("trusted public credentials")
			}
			t.Setenv(u.APIKeyEnv, "env-value")
			if got, err := Credential(u.APIKeyEnv); err != nil || got != "env-value" {
				t.Fatal("environment must win", err)
			}
		})
	}
}
