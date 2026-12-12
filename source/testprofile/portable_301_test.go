package testprofile

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestPasswordFreePortableExportPreservesEveryProfileSetting(t *testing.T) {
	p := dummy()
	p.Kind = "full"
	p.Delay = "3600000"
	p.Status = "Interim-Update"
	p.Session = "transaction-abc"
	p.SessionTime = "321"
	p.Requests = "7"
	p.Threads = "3"
	p.Timeout = "31"
	p.Extra = "NAS-IP-Address = 192.0.2.8; Filter-Id = lab"
	path := filepath.Join(t.TempDir(), "all.radsecprofile")
	if err := ExportFile(path, p, ""); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) == 0 || raw[0] != '{' {
		t.Fatalf("expected readable JSON export, got prefix %q", raw[:min(len(raw), 16)])
	}
	q, err := ImportFile(path, "")
	if err != nil {
		t.Fatal(err)
	}
	p.Version = 1
	if !reflect.DeepEqual(p, q) {
		t.Fatalf("profile changed across export/import:\nwant: %+v\ngot: %+v", p, q)
	}
}
func TestShortOptionalPassphraseStillEncrypts(t *testing.T) {
	p := dummy()
	path := filepath.Join(t.TempDir(), "encrypted.radsecprofile")
	if err := ExportFile(path, p, "test"); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) == 0 || raw[0] == '{' {
		t.Fatal("nonempty passphrase produced plaintext")
	}
	if _, err := ImportFile(path, "wrong"); err == nil {
		t.Fatal("wrong password succeeded")
	}
	got, err := ImportFile(path, "test")
	if err != nil {
		t.Fatal(err)
	}
	p.Version = 1
	if !reflect.DeepEqual(got, p) {
		t.Fatal("encrypted round trip changed fields")
	}
}
