package model

import (
	"bytes"
	"io"
	"os/exec"
	"strings"
	"testing"
)

func TestOpenSSLDecryptReaderMatchesOpenSSLCLI(t *testing.T) {
	t.Parallel()
	opensslPath, err := exec.LookPath("openssl")
	if err != nil {
		t.Skip("openssl binary not installed; skipping CLI interop test")
	}

	passphrase := "d45898e01c995facea1a080008284343a35cc464376feb6f59e65fe9397ddd30"
	// Test both small and multi-chunk (>64 KiB) payloads.
	for _, payload := range [][]byte{
		[]byte("hello gpt-share-scout\n"),
		bytes.Repeat([]byte("{\"hostname\":\"test.example.com\",\"origin\":\"ct\"}\n"), 2000),
	} {
		cmd := exec.Command(opensslPath, "enc", "-aes-256-cbc", "-pbkdf2", "-salt", "-pass", "pass:"+passphrase)
		cmd.Stdin = bytes.NewReader(payload)
		ciphertext, err := cmd.Output()
		if err != nil {
			t.Fatalf("openssl encrypt failed: %v", err)
		}

		decReader, err := NewOpenSSLDecryptReader(bytes.NewReader(ciphertext), passphrase)
		if err != nil {
			t.Fatalf("NewOpenSSLDecryptReader failed: %v", err)
		}
		got, err := io.ReadAll(decReader)
		if err != nil {
			t.Fatalf("decrypt read failed: %v", err)
		}
		if !bytes.Equal(got, payload) {
			t.Fatalf("decrypted payload mismatch: got %d bytes, want %d bytes", len(got), len(payload))
		}

		// Wrong passphrase must fail cleanly on padding validation.
		badReader, err := NewOpenSSLDecryptReader(bytes.NewReader(ciphertext), "wrong-key")
		if err != nil {
			t.Fatalf("NewOpenSSLDecryptReader(bad key) init failed: %v", err)
		}
		_, err = io.ReadAll(badReader)
		if err == nil || !strings.Contains(err.Error(), "invalid padding") {
			t.Fatalf("expected invalid padding error for wrong key, got %v", err)
		}
	}
}
