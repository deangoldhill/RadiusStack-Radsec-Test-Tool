package testprofile

import (
	"bytes"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestPortableFileRoundTripAndNoOverwrite(t *testing.T) {
	p := dummy()
	p.Version = 1
	path := filepath.Join(t.TempDir(), "dummy.radsecprofile")
	if err := ExportFile(path, p, "dummy-passphrase-very-long"); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range []string{p.Secret, p.Password, string(p.Key)} {
		if bytes.Contains(raw, []byte(v)) {
			t.Fatal("plaintext exported")
		}
	}
	if err := ExportFile(path, p, "dummy-passphrase-very-long"); err == nil {
		t.Fatal("existing export overwritten")
	}
	got, err := ImportFile(path, "dummy-passphrase-very-long")
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, p) {
		t.Fatal("file round trip mismatch")
	}
}
