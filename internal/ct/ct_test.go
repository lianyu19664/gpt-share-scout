package ct

import (
	"context"
	"crypto/x509"
	"encoding/binary"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestFetchCheckpointAndTileContentType(t *testing.T) {
	t.Parallel()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/checkpoint":
			w.Header().Set("Content-Type", "text/plain")
			_, err := w.Write([]byte("tree_size 3\nroot_hash abc\n"))
			if err != nil {
				t.Fatalf("write checkpoint: %v", err)
			}
		case "/tile/data/000.p/3":
			w.Header().Set("Content-Type", "application/octet-stream; charset=binary")
			if _, err := w.Write(tileLeaf(1_700_000_000_000, []byte("not-a-certificate"))); err != nil {
				t.Fatalf("write tile: %v", err)
			}
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	checkpoint, err := FetchCheckpoint(context.Background(), server.Client(), server.URL)
	if err != nil {
		t.Fatalf("fetch checkpoint: %v", err)
	}
	if checkpoint.TreeSize != 3 {
		t.Fatalf("tree size = %d, want 3", checkpoint.TreeSize)
	}
	entries, err := fetchTile(context.Background(), server.Client(), server.URL, 0, true, 3)
	if err != nil {
		t.Fatalf("fetch tile: %v", err)
	}
	if len(entries) != 1 || string(entries[0].CertificateDER) != "not-a-certificate" {
		t.Fatalf("unexpected tile entries: %#v", entries)
	}
}

func TestFetchTileRejectsNonBinaryContentType(t *testing.T) {
	t.Parallel()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, err := w.Write([]byte("bad"))
		if err != nil {
			t.Fatalf("write response: %v", err)
		}
	}))
	defer server.Close()
	_, err := fetchTile(context.Background(), server.Client(), server.URL, 0, false, 1)
	if err == nil || !strings.Contains(err.Error(), "invalid Content-Type") {
		t.Fatalf("expected content-type error, got %v", err)
	}
}

func TestParseTileLeafWireFormat(t *testing.T) {
	t.Parallel()
	payload := []byte("certificate")
	body := tileLeaf(1_700_000_000_000, payload)
	entries, err := parseTile(body)
	if err != nil {
		t.Fatalf("parse tile leaf: %v", err)
	}
	if len(entries) != 1 || string(entries[0].CertificateDER) != string(payload) {
		t.Fatalf("unexpected entries: %#v", entries)
	}
	if entries[0].Timestamp.IsZero() {
		t.Fatalf("timestamp was not parsed")
	}
}

func TestParseGeneratedStaticTile(t *testing.T) {
	t.Parallel()
	path := filepath.Join("..", "..", "testdata", "ct_tiles", "tile", "data", "000")
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read generated tile: %v", err)
	}
	entries, err := parseTile(body)
	if err != nil {
		t.Fatalf("parse generated tile: %v", err)
	}
	if len(entries) == 0 || entries[0].Timestamp.IsZero() {
		t.Fatalf("generated tile had no timestamped entries")
	}
}

func TestStaticTilePath(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		index uint64
		want  string
	}{
		{index: 0, want: "tile/data/000"},
		{index: 1234, want: "tile/data/x001/234"},
		{index: 4342343, want: "tile/data/x004/x342/343"},
	} {
		if got := staticTilePath(test.index, false, 0); got != test.want {
			t.Errorf("staticTilePath(%d) = %q, want %q", test.index, got, test.want)
		}
	}
	if got := staticTilePath(4342343, true, 128); got != "tile/data/x004/x342/343.p/128" {
		t.Fatalf("partial staticTilePath = %q", got)
	}
}

func TestLetsEncryptLookbackDetection(t *testing.T) {
	t.Parallel()
	for _, shard := range []Shard{
		{Name: "let_s_encrypt_sycamore_2026h2"},
		{Provider: "Let's Encrypt"},
		{LogURL: "https://letsencrypt.example/log"},
		{MonitoringURL: "https://mon.letsencrypt.example/log"},
	} {
		if !isLetsEncryptShard(shard) {
			t.Fatalf("shard %+v was not recognized as Let's Encrypt", shard)
		}
	}
	if isLetsEncryptShard(Shard{Name: "google_parcelyard2026h2", Provider: "google"}) {
		t.Fatal("Google shard was recognized as Let's Encrypt")
	}
}

func tileLeaf(timestamp int64, certificate []byte) []byte {
	body := make([]byte, 0, 8+2+3+len(certificate)+2+2)
	var timestampBytes [8]byte
	binary.BigEndian.PutUint64(timestampBytes[:], uint64(timestamp))
	body = append(body, timestampBytes[:]...)
	body = append(body, 0, 0)
	body = append(body, byte(len(certificate)>>16), byte(len(certificate)>>8), byte(len(certificate)))
	body = append(body, certificate...)
	body = append(body, 0, 0)
	body = append(body, 0, 0)
	return body
}

func TestCertificateNamePruning(t *testing.T) {
	t.Parallel()
	names := certificateNames(fakeCertificate("WWW.Example.com", "*.Example.com", "xn--bad.example"))
	if len(names) != 2 || names[0] != "www.example.com" || names[1] != "example.com" {
		t.Fatalf("normalized names = %#v", names)
	}
	if registrableApex("foo.example.co.uk") != "example.co.uk" {
		t.Fatalf("PSL apex computation failed")
	}
	if !isCloudSuffix("foo.amazonaws.com") {
		t.Fatalf("cloud suffix not detected")
	}
}

// fakeCertificate supplies the DNS names through an x509.Certificate without
// requiring key generation for this normalization test.
func fakeCertificate(names ...string) *x509.Certificate {
	return &x509.Certificate{DNSNames: names}
}
