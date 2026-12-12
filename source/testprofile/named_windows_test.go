//go:build windows

package testprofile

import (
	"bytes"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestNamedProfilesRoundTripAndIsolation(t *testing.T) {
	t.Setenv("APPDATA", t.TempDir())
	a := dummy()
	a.Version = 1
	b := dummy()
	b.Version = 1
	b.Host = "other.invalid"
	b.Secret = "another-dummy-secret"
	for name, p := range map[string]Profile{"Lab_A": a, "Lab-B": b} {
		if err := SaveNamed(name, p); err != nil {
			t.Fatal(err)
		}
	}
	names, err := ListNamed()
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(names, []string{"Lab-B", "Lab_A"}) {
		t.Fatalf("names: %v", names)
	}
	for name, want := range map[string]Profile{"Lab_A": a, "Lab-B": b} {
		got, err := LoadNamed(name)
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Fatalf("%s: %v %v", name, got, err)
		}
		raw, err := os.ReadFile(filepath.Join(os.Getenv("APPDATA"), "RadSecConnectionLab", "profiles", name+".dpapi"))
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(raw, []byte(want.Secret)) || bytes.Contains(raw, []byte(want.Host)) {
			t.Fatal("plaintext on disk")
		}
	}
	if err := DeleteNamed("Lab_A"); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadNamed("Lab_A"); !os.IsNotExist(err) {
		t.Fatalf("deleted name still loads: %v", err)
	}
	got, err := LoadNamed("Lab-B")
	if err != nil || !reflect.DeepEqual(got, b) {
		t.Fatal("other profile changed", err)
	}
}

func TestNamedProfileInvalidNamesNeverEscape(t *testing.T) {
	t.Setenv("APPDATA", t.TempDir())
	for _, name := range []string{"", ".", "..", "../other", "a/b", "a\\b", "a:b", " leading", "trailing ", "é", "CON", "PRN", "name.", string(bytes.Repeat([]byte{'x'}, 49))} {
		if err := ValidateName(name); err == nil {
			t.Errorf("accepted %q", name)
		}
		if err := SaveNamed(name, dummy()); err == nil {
			t.Errorf("saved %q", name)
		}
		if _, err := LoadNamed(name); err == nil {
			t.Errorf("loaded %q", name)
		}
		if err := DeleteNamed(name); err == nil {
			t.Errorf("deleted %q", name)
		}
	}
	if _, err := os.Stat(filepath.Join(os.Getenv("APPDATA"), "other.dpapi")); !os.IsNotExist(err) {
		t.Fatal("escaped profile directory")
	}
}

func TestNamedProfileReplaceAndLegacyDefault(t *testing.T) {
	t.Setenv("APPDATA", t.TempDir())
	a := dummy()
	a.Version = 1
	if err := SaveLocal(a); err != nil {
		t.Fatal(err)
	}
	names, err := ListNamed()
	if err != nil || !reflect.DeepEqual(names, []string{"Default"}) {
		t.Fatalf("legacy not visible: %v %v", names, err)
	}
	got, err := LoadNamed("Default")
	if err != nil || !reflect.DeepEqual(got, a) {
		t.Fatal(err)
	}
	a.Host = "replacement.invalid"
	if err := SaveNamed("Default", a); err != nil {
		t.Fatal(err)
	}
	got, err = LoadLocal()
	if err != nil || !reflect.DeepEqual(got, a) {
		t.Fatal("legacy replacement failed", err)
	}
	if err := DeleteNamed("Default"); err != nil {
		t.Fatal(err)
	}
	names, err = ListNamed()
	if err != nil || len(names) != 0 {
		t.Fatal(names, err)
	}
}

func TestNamedListIgnoresUnrelatedFiles(t *testing.T) {
	t.Setenv("APPDATA", t.TempDir())
	d := filepath.Join(os.Getenv("APPDATA"), "RadSecConnectionLab", "profiles")
	if err := os.MkdirAll(d, 0700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"bad name.dpapi", "valid.tmp", "..dpapi"} {
		if err := os.WriteFile(filepath.Join(d, name), []byte("dummy"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	names, err := ListNamed()
	if err != nil || len(names) != 0 {
		t.Fatalf("unexpected names: %v %v", names, err)
	}
}
