//go:build windows

package testprofile

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"syscall"
	"unsafe"
)

type dataBlob struct {
	size uint32
	data *byte
}

var crypt32 = syscall.NewLazyDLL("crypt32.dll")
var kernel32 = syscall.NewLazyDLL("kernel32.dll")
var protect = crypt32.NewProc("CryptProtectData")
var unprotect = crypt32.NewProc("CryptUnprotectData")
var localFree = kernel32.NewProc("LocalFree")
var moveFileEx = kernel32.NewProc("MoveFileExW")

func dpapi(input []byte, encrypt bool) ([]byte, error) {
	if len(input) == 0 {
		return nil, errors.New("empty profile")
	}
	in := dataBlob{uint32(len(input)), &input[0]}
	var out dataBlob
	proc := protect
	if !encrypt {
		proc = unprotect
	}
	ok, _, _ := proc.Call(uintptr(unsafe.Pointer(&in)), 0, 0, 0, 0, 1, uintptr(unsafe.Pointer(&out))) // CRYPTPROTECT_UI_FORBIDDEN; current Windows user
	runtime.KeepAlive(input)
	if ok == 0 {
		return nil, errors.New("Windows profile protection failed")
	}
	defer localFree.Call(uintptr(unsafe.Pointer(out.data)))
	if out.data == nil || out.size == 0 || out.size > maxPlainBytes+4096 {
		return nil, errors.New("invalid protected profile")
	}
	return append([]byte(nil), unsafe.Slice(out.data, int(out.size))...), nil
}
func localPath() (string, error) {
	base := os.Getenv("APPDATA")
	if base == "" {
		return "", errors.New("APPDATA unavailable")
	}
	return filepath.Join(base, "RadSecConnectionLab", "test-profile.dpapi"), nil
}
func SaveLocal(p Profile) error {
	path, err := localPath()
	if err != nil {
		return err
	}
	return saveAt(path, p)
}
func saveAt(path string, p Profile) error {
	raw, err := Marshal(p)
	if err != nil {
		return err
	}
	ciphertext, err := dpapi(raw, true)
	clear(raw)
	if err != nil {
		return err
	}
	defer clear(ciphertext)
	if os.MkdirAll(filepath.Dir(path), 0700) != nil {
		return errors.New("cannot create profile directory")
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".profile-*")
	if err != nil {
		return errors.New("cannot create protected profile")
	}
	defer os.Remove(f.Name())
	if err = f.Chmod(0600); err == nil {
		_, err = f.Write(ciphertext)
	}
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err == nil {
		err = closeErr
	}
	if err != nil {
		return errors.New("cannot write protected profile")
	}
	src := syscall.StringToUTF16Ptr(f.Name())
	dst := syscall.StringToUTF16Ptr(path)
	ok, _, _ := moveFileEx.Call(uintptr(unsafe.Pointer(src)), uintptr(unsafe.Pointer(dst)), 0x1|0x8)
	runtime.KeepAlive(src)
	runtime.KeepAlive(dst)
	if ok == 0 {
		return errors.New("cannot replace protected profile")
	}
	return nil
}
func LoadLocal() (Profile, error) {
	path, err := localPath()
	if err != nil {
		return Profile{}, err
	}
	return loadAt(path)
}
func loadAt(path string) (Profile, error) {
	f, err := os.Open(path)
	if err != nil {
		return Profile{}, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || info.Size() < 1 || info.Size() > maxPlainBytes+4096 {
		return Profile{}, errors.New("invalid protected profile size")
	}
	data, err := io.ReadAll(io.LimitReader(f, maxPlainBytes+4097))
	if err != nil || len(data) > maxPlainBytes+4096 {
		return Profile{}, errors.New("cannot read protected profile")
	}
	defer clear(data)
	raw, err := dpapi(data, false)
	if err != nil {
		return Profile{}, err
	}
	defer clear(raw)
	return Unmarshal(raw)
}
func ForgetLocal() error {
	path, err := localPath()
	if err != nil {
		return err
	}
	return deleteAt(path)
}
func deleteAt(path string) error {
	err := os.Remove(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return errors.New("cannot remove protected profile")
	}
	return nil
}
