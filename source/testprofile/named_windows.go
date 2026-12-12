//go:build windows

package testprofile

import (
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// ValidateName accepts a bounded portable filename, with no Windows device names.
func ValidateName(name string) error {
	if len(name) < 1 || len(name) > 48 {
		return errors.New("profile name must be 1..48 characters")
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		letter := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
		digit := c >= '0' && c <= '9'
		if !letter && !digit && (i == 0 || c != '-' && c != '_') {
			return errors.New("profile name must use ASCII letters, digits, hyphen or underscore")
		}
	}
	upper := strings.ToUpper(name)
	switch upper {
	case "CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$":
		return errors.New("reserved Windows filename")
	}
	if len(upper) == 4 && (strings.HasPrefix(upper, "COM") || strings.HasPrefix(upper, "LPT")) && upper[3] >= '1' && upper[3] <= '9' {
		return errors.New("reserved Windows filename")
	}
	return nil
}
func namedPath(name string) (string, error) {
	if err := ValidateName(name); err != nil {
		return "", err
	}
	path, err := localPath()
	if err != nil {
		return "", err
	}
	if strings.EqualFold(name, "Default") {
		return path, nil
	} // original single-slot profile remains accessible
	return filepath.Join(filepath.Dir(path), "profiles", name+".dpapi"), nil
}
func SaveNamed(name string, p Profile) error {
	path, err := namedPath(name)
	if err != nil {
		return err
	}
	return saveAt(path, p)
}
func LoadNamed(name string) (Profile, error) {
	path, err := namedPath(name)
	if err != nil {
		return Profile{}, err
	}
	return loadAt(path)
}
func DeleteNamed(name string) error {
	path, err := namedPath(name)
	if err != nil {
		return err
	}
	return deleteAt(path)
}
func ListNamed() ([]string, error) {
	path, err := localPath()
	if err != nil {
		return nil, err
	}
	names := []string{}
	if info, err := os.Lstat(path); err == nil && info.Mode().IsRegular() {
		names = append(names, "Default")
	} else if err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	entries, err := os.ReadDir(filepath.Join(filepath.Dir(path), "profiles"))
	if os.IsNotExist(err) {
		return names, nil
	}
	if err != nil {
		return nil, err
	}
	for _, entry := range entries {
		if !entry.Type().IsRegular() {
			continue
		}
		name := strings.TrimSuffix(entry.Name(), ".dpapi")
		if name == entry.Name() || strings.EqualFold(name, "Default") || ValidateName(name) != nil {
			continue
		}
		names = append(names, name)
	}
	sort.Strings(names)
	return names, nil
}
