//go:build windows

package testprofile

import (
	"bytes"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestLocalProfileIsDPAPIProtected(t *testing.T) {
	t.Setenv("APPDATA", t.TempDir())
	p := dummy()
	p.Version = 1
	if err := SaveLocal(p); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(os.Getenv("APPDATA"), "RadSecConnectionLab", "test-profile.dpapi"))
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{p.Secret, p.Username, p.Password, string(p.Cert)} {
		if bytes.Contains(raw, []byte(s)) {
			t.Fatal("local plaintext leaked")
		}
	}
	got, err := LoadLocal()
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, p) {
		t.Fatal("local profile mismatch")
	}
	if err := ForgetLocal(); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadLocal(); !os.IsNotExist(err) {
		t.Fatal("forgotten profile still exists")
	}
}
