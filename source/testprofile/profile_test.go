package testprofile

import (
	"bytes"
	"reflect"
	"strings"
	"testing"
)

func dummy() Profile {
	return Profile{
		Host: "dummy.invalid", Port: "2083", Secret: "dummy-shared-secret-947", SNI: "dummy.invalid", TLS: "1.3", Mode: "Separate PEM", CA: []byte("dummy CA bytes"), Cert: []byte("dummy cert bytes"), Key: []byte("dummy key bytes"), KeyPass: "dummy-key-pass", Kind: "auth", Username: "dummy-user-947", Password: "dummy-password-947", Status: "Start", Session: "dummy-session", SessionTime: "23", Requests: "3", Threads: "2", Timeout: "12", Extra: "NAS-Identifier = dummy",
	}
}
func TestPortableRoundTripWithoutPlaintext(t *testing.T) {
	p := dummy()
	p.Version = 1
	raw, err := Encrypt(p, "dummy-passphrase-very-long")
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{p.Secret, p.Username, p.Password, string(p.CA), string(p.Cert), string(p.Key), p.Host} {
		if bytes.Contains(raw, []byte(secret)) {
			t.Fatalf("plaintext leaked in encrypted export")
		}
	}
	got, err := Decrypt(raw, "dummy-passphrase-very-long")
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, p) {
		t.Fatalf("round trip mismatch: %#v", got)
	}
}
func TestPortableRejectsWrongPassphraseAndTampering(t *testing.T) {
	if _, err := Encrypt(dummy(), ""); err == nil {
		t.Fatal("encrypted format accepted a blank passphrase")
	}
	raw, err := Encrypt(dummy(), "dummy-passphrase-very-long")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Decrypt(raw, "wrong-passphrase-long"); err == nil {
		t.Fatal("wrong passphrase accepted")
	}
	raw[len(raw)-1] ^= 1
	if _, err := Decrypt(raw, "dummy-passphrase-very-long"); err == nil {
		t.Fatal("tampered export accepted")
	}
	if _, err := Decrypt([]byte(strings.Repeat("X", MaxExportBytes+1)), "dummy-passphrase-very-long"); err == nil {
		t.Fatal("oversized export accepted")
	}
}
func TestFullProfilePreservesDelay(t *testing.T) {
	p := dummy()
	p.Kind = "full"
	p.Delay = "250"
	raw, err := Encrypt(p, "dummy-passphrase-very-long")
	if err != nil {
		t.Fatal(err)
	}
	got, err := Decrypt(raw, "dummy-passphrase-very-long")
	if err != nil {
		t.Fatal(err)
	}
	if got.Kind != "full" || got.Delay != "250" {
		t.Fatal("full kind or delay lost")
	}
	p.Delay = "-1"
	if err := Validate(p); err == nil {
		t.Fatal("negative delay accepted")
	}
}
func TestProfileRejectsIncompleteMaterialAndInvalidSettings(t *testing.T) {
	p := dummy()
	p.Key = nil
	if err := Validate(p); err == nil {
		t.Fatal("missing PEM key accepted")
	}
	p = dummy()
	p.Port = "65536"
	if err := Validate(p); err == nil {
		t.Fatal("invalid port accepted")
	}
	p = dummy()
	p.Mode = "P12/PFX"
	p.Cert = nil
	p.Key = nil
	p.P12 = []byte("dummy P12 bytes")
	p.P12Pass = "dummy-p12-pass"
	if err := Validate(p); err != nil {
		t.Fatal(err)
	}
}
