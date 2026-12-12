package testprofile

import (
	"errors"
	"io"
	"os"
)

// ExportFile writes a readable JSON profile without a password, or an encrypted
// profile when a password is supplied. It refuses to overwrite an existing file.
func ExportFile(path string, p Profile, passphrase string) error {
	var data []byte
	var err error
	if passphrase == "" {
		data, err = Marshal(p) // readable JSON, including credentials and certificate bytes
	} else {
		data, err = Encrypt(p, passphrase)
	}
	if err != nil {
		return err
	}
	defer clear(data)
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return errors.New("cannot create export (file may already exist)")
	}
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err == nil {
		err = closeErr
	}
	if err != nil {
		os.Remove(path)
		return errors.New("cannot write profile export")
	}
	return nil
}
func ImportFile(path, passphrase string) (Profile, error) {
	f, err := os.Open(path)
	if err != nil {
		return Profile{}, errors.New("cannot open profile file")
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || info.Size() < 1 || info.Size() > MaxExportBytes {
		return Profile{}, errors.New("invalid profile file size")
	}
	data, err := io.ReadAll(io.LimitReader(f, MaxExportBytes+1))
	if err != nil || len(data) == 0 || len(data) > MaxExportBytes {
		return Profile{}, errors.New("cannot read profile file")
	}
	defer clear(data)
	if data[0] == '{' {
		return Unmarshal(data)
	}
	return Decrypt(data, passphrase)
}
