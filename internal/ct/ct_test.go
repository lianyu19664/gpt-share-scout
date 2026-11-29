package ct

import (
	"context"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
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

func TestFetchTilePartialFallbackToFullOn404(t *testing.T) {
	t.Parallel()
	var partialHits, fullHits atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/tile/data/000.p/3":
			partialHits.Add(1)
			http.NotFound(w, r)
		case "/tile/data/000":
			fullHits.Add(1)
			w.Header().Set("Content-Type", "application/octet-stream")
			if _, err := w.Write(tileLeaf(1_700_000_000_000, []byte("promoted-full-tile"))); err != nil {
				t.Fatalf("write full tile: %v", err)
			}
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	entries, err := fetchTile(context.Background(), server.Client(), server.URL, 0, true, 3)
	if err != nil {
		t.Fatalf("fetch tile with partial fallback failed: %v", err)
	}
	if partialHits.Load() != 1 || fullHits.Load() != 1 {
		t.Fatalf("hits partial=%d full=%d, want 1 and 1", partialHits.Load(), fullHits.Load())
	}
	if len(entries) != 1 || string(entries[0].CertificateDER) != "promoted-full-tile" {
		t.Fatalf("unexpected entries: %#v", entries)
	}
}

func TestFetchTileRetriesTransientEOF(t *testing.T) {
	t.Parallel()
	var attempts atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := attempts.Add(1)
		if n == 1 {
			hj, ok := w.(http.Hijacker)
			if ok {
				conn, _, err := hj.Hijack()
				if err == nil {
					_ = conn.Close()
					return
				}
			}
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		if _, err := w.Write(tileLeaf(1_700_000_000_000, []byte("recovered-after-eof"))); err != nil {
			t.Fatalf("write tile: %v", err)
		}
	}))
	defer server.Close()

	entries, err := fetchTile(context.Background(), server.Client(), server.URL, 0, false, 256)
	if err != nil {
		t.Fatalf("expected retry recovery after EOF, got: %v", err)
	}
	if attempts.Load() < 2 {
		t.Fatalf("expected at least 2 attempts, got %d", attempts.Load())
	}
	if len(entries) != 1 || string(entries[0].CertificateDER) != "recovered-after-eof" {
		t.Fatalf("unexpected entries: %#v", entries)
	}
}

func TestSplitTileRange(t *testing.T) {
	t.Parallel()
	shard := Shard{Name: "geomys_tuscolo2026h2", MonitoringURL: "https://example.test", Provider: "geomys"}
	parts := SplitTileRange(shard, 1000*tileWidth, 10, 609, 250)
	if len(parts) != 3 {
		t.Fatalf("len(parts) = %d, want 3", len(parts))
	}
	if parts[0].Name != "geomys_tuscolo2026h2_p01" || parts[0].StartTile != 10 || parts[0].EndTile != 259 {
		t.Fatalf("unexpected part 0: %+v", parts[0])
	}
	if parts[1].Name != "geomys_tuscolo2026h2_p02" || parts[1].StartTile != 260 || parts[1].EndTile != 509 {
		t.Fatalf("unexpected part 1: %+v", parts[1])
	}
	if parts[2].Name != "geomys_tuscolo2026h2_p03" || parts[2].StartTile != 510 || parts[2].EndTile != 609 {
		t.Fatalf("unexpected part 2: %+v", parts[2])
	}
	single := SplitTileRange(shard, 100*tileWidth, 0, 99, 250)
	if len(single) != 1 || single[0].Name != "geomys_tuscolo2026h2" {
		t.Fatalf("expected single unsplit shard, got %+v", single)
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

func TestIsRetryableErrHTTP2(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	for _, msg := range []string{
		"http2: client connection force closed via ClientConn.Close",
		"net/http: timeout awaiting response headers",
		"read tcp: connection reset by peer",
	} {
		if !isRetryableErr(ctx, errors.New(msg)) {
			t.Fatalf("expected error %q to be retryable", msg)
		}
	}
	if isRetryableErr(ctx, context.Canceled) {
		t.Fatal("context.Canceled should not be retryable")
	}
}

func TestWatermarkStateRoundTripAndNextStartTile(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")

	empty, err := LoadWatermarkState(path)
	if err != nil {
		t.Fatalf("load missing state: %v", err)
	}
	if len(empty.Logs) != 0 {
		t.Fatalf("expected empty logs, got %d", len(empty.Logs))
	}

	want := WatermarkState{
		Version: 1,
		Logs: map[string]LogWatermark{
			"https://example.test/log": {
				MonitoringURL: "https://example.test/log",
				TreeSize:      515,
				LastTile:      2,
			},
		},
	}
	if err := SaveWatermarkState(path, want); err != nil {
		t.Fatalf("save state: %v", err)
	}
	got, err := LoadWatermarkState(path)
	if err != nil {
		t.Fatalf("load state: %v", err)
	}
	wm := got.Logs["https://example.test/log"]
	if wm.TreeSize != 515 || wm.LastTile != 2 {
		t.Fatalf("unexpected watermark: %+v", wm)
	}
	// Partial trailing tile (515 % 256 != 0) must be re-scanned from LastTile.
	if next := NextStartTile(wm); next != 2 {
		t.Fatalf("NextStartTile(partial) = %d, want 2", next)
	}
	// Full trailing tile (512 % 256 == 0) advances to LastTile + 1.
	if next := NextStartTile(LogWatermark{TreeSize: 512, LastTile: 1}); next != 2 {
		t.Fatalf("NextStartTile(full) = %d, want 2", next)
	}
}

func TestPlanShardRangesIncrementalMinStart(t *testing.T) {
	t.Parallel()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/checkpoint" {
			w.Header().Set("Content-Type", "text/plain")
			_, _ = w.Write([]byte("tree_size 1280\nroot_hash abc\n"))
			return
		}
		http.NotFound(w, r)
	}))
	defer server.Close()

	shard := Shard{Name: "test_log", MonitoringURL: server.URL, Provider: "geomys"}
	// TreeSize 1280 => lastTile = 4; MinStartTile = 3 => expects [3, 4] without fetching any tiles.
	parts, err := PlanShardRanges(context.Background(), Config{
		HTTPClient:   server.Client(),
		HasMinStart:  true,
		MinStartTile: 3,
	}, shard, 10)
	if err != nil {
		t.Fatalf("incremental plan failed: %v", err)
	}
	if len(parts) != 1 || parts[0].StartTile != 3 || parts[0].EndTile != 4 || parts[0].TreeSize != 1280 {
		t.Fatalf("unexpected incremental parts: %+v", parts)
	}
	// MinStartTile past lastTile => empty plan (0 new tiles).
	none, err := PlanShardRanges(context.Background(), Config{
		HTTPClient:   server.Client(),
		HasMinStart:  true,
		MinStartTile: 5,
	}, shard, 10)
	if err != nil {
		t.Fatalf("up-to-date incremental plan failed: %v", err)
	}
	if len(none) != 0 {
		t.Fatalf("expected 0 parts when up-to-date, got %+v", none)
	}
}

func TestMultiLevelPublicSuffixAndInfraNoise(t *testing.T) {
	t.Parallel()
	cases := map[string]string{
		"example.com":    "com",
		"example.co.uk":  "co.uk",
		"example.com.au": "com.au",
		"example.org.nz": "org.nz",
		"example.com.br": "com.br",
	}
	for apex, want := range cases {
		if got := extractTLD(apex); got != want {
			t.Errorf("extractTLD(%q) = %q, want %q", apex, got, want)
		}
	}
	if !isInfraNoiseSubdomain("mail.example.com", "example.com") {
		t.Fatal("expected mail.example.com to be pruned as infra noise")
	}
	if !isInfraNoiseSubdomain("cpanel.example.co.uk", "example.co.uk") {
		t.Fatal("expected cpanel.example.co.uk to be pruned as infra noise")
	}
	if isInfraNoiseSubdomain("example.com", "example.com") {
		t.Fatal("apex domain must not be pruned")
	}
	if isInfraNoiseSubdomain("chat.example.com", "example.com") {
		t.Fatal("business subdomain chat.example.com must not be pruned")
	}
}

func TestParseTileReaderAssignsLocalIndex(t *testing.T) {
	t.Parallel()
	body := append(tileLeaf(1_700_000_000_000, []byte("c0")), tileLeaf(1_700_000_001_000, []byte("c1"))...)
	entries, err := parseTile(body)
	if err != nil {
		t.Fatalf("parseTile failed: %v", err)
	}
	if len(entries) != 2 || entries[0].LocalIndex != 0 || entries[1].LocalIndex != 1 {
		t.Fatalf("unexpected local indices: %+v", entries)
	}
}

func TestCertMetadataAndDeepSubdomainPruning(t *testing.T) {
	t.Parallel()
	dvCert := &x509.Certificate{DNSNames: []string{"chat.example.com", "example.com"}}
	if shouldPruneCertificate(dvCert) {
		t.Fatal("standard DV cert with 2 SANs must not be pruned")
	}
	ovCert := &x509.Certificate{
		Subject:  pkix.Name{Organization: []string{"Example Corp"}},
		DNSNames: []string{"example.com"},
	}
	if !shouldPruneCertificate(ovCert) {
		t.Fatal("OV/EV cert with Organization must be pruned")
	}
	bulkCert := &x509.Certificate{
		DNSNames: []string{"a1.com", "a2.com", "a3.com", "a4.com", "a5.com", "a6.com", "a7.com", "a8.com", "a9.com", "a10.com", "a11.com"},
	}
	if !shouldPruneCertificate(bulkCert) {
		t.Fatal("bulk hosting cert with >10 SANs must be pruned")
	}
	if !isDeepSubdomain("a1b2.prod.us-east-1.corp.com") {
		t.Fatal("5-label subdomain should be pruned")
	}
	if isDeepSubdomain("chat.ai.example.com") {
		t.Fatal("4-label subdomain must not be pruned")
	}
}
