package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aldinokemal/go-whatsapp-web-multidevice/infrastructure/voip/wire"
	"github.com/stretchr/testify/require"
)

func TestKeygenAndSignRoundTrip(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "worker.key")
	binPath := filepath.Join(dir, "gowa-voip-linux-amd64")
	payload := []byte("dummy-worker-binary")
	require.NoError(t, os.WriteFile(binPath, payload, 0o755))

	var out bytes.Buffer
	require.NoError(t, run([]string{"keygen", "-out", keyPath}, &out))
	pubBytes, err := base64.StdEncoding.DecodeString(strings.TrimSpace(out.String()))
	require.NoError(t, err)
	require.Len(t, pubBytes, ed25519.PublicKeySize)

	// Without -force, keygen must refuse to overwrite an existing key.
	require.Error(t, run([]string{"keygen", "-out", keyPath}, &out))

	out.Reset()
	require.NoError(t, run([]string{
		"sign", "-key", keyPath, "-bin", binPath,
		"-version", "0.3.0", "-os", "linux", "-arch", "amd64",
	}, &out))

	data, err := os.ReadFile(binPath + ".json")
	require.NoError(t, err)
	sig, err := os.ReadFile(binPath + ".sig")
	require.NoError(t, err)
	require.True(t, ed25519.Verify(ed25519.PublicKey(pubBytes), data, sig))

	var m manifest
	require.NoError(t, json.Unmarshal(data, &m))
	sum := sha256.Sum256(payload)
	require.Equal(t, manifest{
		Version:  "0.3.0",
		Protocol: wire.Protocol,
		OS:       "linux",
		Arch:     "amd64",
		SHA256:   hex.EncodeToString(sum[:]),
	}, m)
}

func TestSignRejectsBadVersion(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "worker.key")
	binPath := filepath.Join(dir, "worker")
	require.NoError(t, os.WriteFile(binPath, []byte("x"), 0o755))
	var out bytes.Buffer
	require.NoError(t, run([]string{"keygen", "-out", keyPath}, &out))
	require.Error(t, run([]string{"sign", "-key", keyPath, "-bin", binPath, "-version", "v1"}, &out))
}
