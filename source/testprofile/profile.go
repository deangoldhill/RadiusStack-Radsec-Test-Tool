package testprofile

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"strconv"
	"strings"

	"golang.org/x/crypto/scrypt"
)

const MaxExportBytes = 12 << 20
const MaxCertificateBytes = 4 << 20
const maxCertificateBytes = MaxCertificateBytes
const maxPlainBytes = 8 << 20
const magic = "RSPRF01\x00"

type Profile struct {
	Version     int    `json:"version"`
	Host        string `json:"host"`
	Port        string `json:"port"`
	Secret      string `json:"secret"`
	SNI         string `json:"sni"`
	TLS         string `json:"tls"`
	Mode        string `json:"mode"`
	CA          []byte `json:"ca,omitempty"`
	Cert        []byte `json:"cert,omitempty"`
	Key         []byte `json:"key,omitempty"`
	KeyPass     string `json:"keyPass,omitempty"`
	P12         []byte `json:"p12,omitempty"`
	P12Pass     string `json:"p12Pass,omitempty"`
	Kind        string `json:"kind"`
	Delay       string `json:"delay,omitempty"`
	Username    string `json:"username"`
	Password    string `json:"password"`
	Status      string `json:"status"`
	Session     string `json:"session"`
	SessionTime string `json:"sessionTime"`
	Requests    string `json:"requests"`
	Threads     string `json:"threads"`
	Timeout     string `json:"timeout"`
	Extra       string `json:"extra"`
}

func number(s string, lo, hi int) bool {
	n, e := strconv.Atoi(s)
	return e == nil && n >= lo && n <= hi
}
func Validate(p Profile) error {
	if p.Version != 0 && p.Version != 1 {
		return errors.New("unsupported profile version")
	}
	if strings.TrimSpace(p.Host) == "" || !number(p.Port, 1, 65535) || p.Secret == "" || p.Username == "" || !number(p.Requests, 1, 10000) || !number(p.Threads, 1, 100) || !number(p.Timeout, 1, 90) || !number(p.SessionTime, 0, 2147483647) {
		return errors.New("invalid profile settings")
	}
	if p.TLS != "1.2" && p.TLS != "1.3" {
		return errors.New("invalid TLS version")
	}
	if p.Kind != "auth" && p.Kind != "acct" && p.Kind != "full" {
		return errors.New("invalid request kind")
	}
	if p.Delay != "" && !number(p.Delay, 0, 3600000) {
		return errors.New("invalid delay milliseconds")
	}
	if p.Status != "Start" && p.Status != "Interim-Update" && p.Status != "Stop" {
		return errors.New("invalid accounting status")
	}
	if len(p.CA) > 1<<20 || len(p.Cert) > maxCertificateBytes || len(p.Key) > maxCertificateBytes || len(p.P12) > maxCertificateBytes {
		return errors.New("certificate material too large")
	}
	switch p.Mode {
	case "Separate PEM":
		if len(p.Cert) == 0 || len(p.Key) == 0 || len(p.P12) != 0 {
			return errors.New("missing or ambiguous PEM material")
		}
	case "P12/PFX":
		if len(p.P12) == 0 || len(p.Cert) != 0 || len(p.Key) != 0 {
			return errors.New("missing or ambiguous P12 material")
		}
	default:
		return errors.New("invalid certificate format")
	}
	for _, v := range []string{p.Host, p.Port, p.Secret, p.SNI, p.KeyPass, p.P12Pass, p.Username, p.Password, p.Session, p.Extra} {
		if len(v) > 4096 {
			return errors.New("profile field too long")
		}
	}
	if len(p.Extra) > 4096 {
		return errors.New("extra attributes too large")
	}
	return nil
}
func Marshal(p Profile) ([]byte, error) {
	if err := Validate(p); err != nil {
		return nil, err
	}
	p.Version = 1
	b, err := json.Marshal(p)
	if err != nil {
		return nil, errors.New("cannot encode profile")
	}
	if len(b) > maxPlainBytes {
		return nil, errors.New("profile too large")
	}
	return b, nil
}
func Unmarshal(raw []byte) (Profile, error) {
	if len(raw) == 0 || len(raw) > maxPlainBytes {
		return Profile{}, errors.New("invalid profile size")
	}
	var p Profile
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&p) != nil || p.Version != 1 {
		return Profile{}, errors.New("invalid profile data")
	}
	if d.Decode(new(any)) != io.EOF {
		return Profile{}, errors.New("invalid profile data")
	}
	if err := Validate(p); err != nil {
		return Profile{}, err
	}
	return p, nil
}
func clear(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// Encrypt produces a self-contained, authenticated, scrypt-derived AES-256-GCM archive.
// Only the fixed header, random salt and nonce remain unencrypted.
func Encrypt(p Profile, passphrase string) ([]byte, error) {
	if passphrase == "" {
		return nil, errors.New("encrypted export needs a passphrase")
	}
	plain, err := Marshal(p)
	if err != nil {
		return nil, err
	}
	defer clear(plain)
	raw := make([]byte, 0, len(plain)+64)
	raw = append(raw, []byte(magic)...)
	salt := make([]byte, 16)
	nonce := make([]byte, 12)
	if _, err = rand.Read(salt); err != nil {
		return nil, errors.New("randomness unavailable")
	}
	if _, err = rand.Read(nonce); err != nil {
		return nil, errors.New("randomness unavailable")
	}
	raw = append(raw, salt...)
	raw = append(raw, nonce...)
	key, err := scrypt.Key([]byte(passphrase), salt, 1<<15, 8, 1, 32)
	if err != nil {
		return nil, errors.New("key derivation failed")
	}
	defer clear(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, errors.New("encryption unavailable")
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, errors.New("encryption unavailable")
	}
	raw = aead.Seal(raw, nonce, plain, raw[:len(magic)])
	if len(raw) > MaxExportBytes {
		return nil, errors.New("encrypted profile too large")
	}
	return raw, nil
}
func Decrypt(raw []byte, passphrase string) (Profile, error) {
	if len(raw) < len(magic)+16+12+16 || len(raw) > MaxExportBytes || string(raw[:len(magic)]) != magic {
		return Profile{}, errors.New("invalid encrypted profile")
	}
	salt := raw[len(magic) : len(magic)+16]
	nonce := raw[len(magic)+16 : len(magic)+28]
	key, err := scrypt.Key([]byte(passphrase), salt, 1<<15, 8, 1, 32)
	if err != nil {
		return Profile{}, errors.New("profile decryption failed")
	}
	defer clear(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		return Profile{}, errors.New("profile decryption failed")
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return Profile{}, errors.New("profile decryption failed")
	}
	plain, err := aead.Open(nil, nonce, raw[len(magic)+28:], raw[:len(magic)])
	if err != nil {
		return Profile{}, errors.New("incorrect passphrase or damaged profile")
	}
	defer clear(plain)
	return Unmarshal(plain)
}
