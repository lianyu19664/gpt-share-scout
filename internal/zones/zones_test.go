package zones

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestFetchCZDSLinksUsesGETAndBearer(t *testing.T) {
	t.Parallel()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Errorf("method = %s, want GET", r.Method)
		}
		if got := r.Header.Get("Authorization"); got != "Bearer test-token" {
			t.Errorf("authorization = %q", got)
		}
		if _, err := w.Write([]byte(`["https://example.test/com.gz"]`)); err != nil {
			t.Errorf("write links response: %v", err)
		}
	}))
	defer server.Close()

	links, err := FetchCZDSLinks(context.Background(), NewHTTPClient(), server.URL, "test-token")
	if err != nil {
		t.Fatalf("FetchCZDSLinks: %v", err)
	}
	if len(links) != 1 || links[0] != "https://example.test/com.gz" {
		t.Fatalf("links = %#v", links)
	}
}

func TestPrepareStreamsGzipAndFiltersParkedAndPunycode(t *testing.T) {
	t.Parallel()
	var compressed bytes.Buffer
	gz := gzip.NewWriter(&compressed)
	zone := "example.com. 300 IN NS ns1.example.net.\n" +
		"www.example.com. 300 IN A 203.0.113.10\n" +
		"parked.test.com. 300 IN NS ns1.sedoparking.com.\n" +
		"parked.test.com. 300 IN A 203.0.113.11\n" +
		"xn--bad.example.com. 300 IN A 203.0.113.12\n"
	if _, err := gz.Write([]byte(zone)); err != nil {
		t.Fatalf("gzip write: %v", err)
	}
	if err := gz.Close(); err != nil {
		t.Fatalf("gzip close: %v", err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Encoding", "gzip")
		if _, err := w.Write(compressed.Bytes()); err != nil {
			t.Errorf("write zone response: %v", err)
		}
	}))
	defer server.Close()

	tmp := t.TempDir()
	out := filepath.Join(tmp, "zones.parquet")
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	result, err := Prepare(ctx, Config{
		ZoneURLs:        []string{server.URL + "/com"},
		MaxLinesPerZone: 2,
		OutParquet:      out,
		HTTPClient:      NewHTTPClient(),
	})
	if err != nil {
		t.Fatalf("Prepare: %v", err)
	}
	if len(result.Apexes) != 1 || result.Apexes[0] != "example.com" {
		t.Fatalf("apexes = %#v", result.Apexes)
	}
	if _, err := os.Stat(out); err != nil {
		t.Fatalf("parquet output: %v", err)
	}
}

func TestResolveTokenFromFile(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "czds.token")
	if err := os.WriteFile(path, []byte("  file-token\n"), 0o600); err != nil {
		t.Fatalf("write token: %v", err)
	}
	got, err := ResolveToken(context.Background(), "", path, "", "", "", NewHTTPClient())
	if err != nil {
		t.Fatalf("ResolveToken: %v", err)
	}
	if got != "file-token" {
		t.Fatalf("token = %q", got)
	}
}

func TestFetchShardsSelectsProvidersAndIntervals(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 11, 18, 0, 0, 0, 0, time.UTC)
	fixture := map[string]any{"operators": []any{
		map[string]any{"name": "Google", "tiled_logs": []any{map[string]any{
			"description": "Google tile", "monitoring_url": "https://google.test", "temporal_interval": map[string]string{"start": "2026-01-01T00:00:00Z", "end": "2026-12-31T00:00:00Z"},
		}}, "logs": []any{map[string]any{
			"description": "legacy ignored", "monitoring_url": "https://legacy.test", "temporal_interval": map[string]string{"start": "2026-01-01T00:00:00Z", "end": "2026-12-31T00:00:00Z"},
		}}},
		map[string]any{"name": "Let's Encrypt", "tiled_logs": []any{map[string]any{
			"description": "old LE", "monitoring_url": "https://old.test", "temporal_interval": map[string]string{"start": "2025-01-01T00:00:00Z", "end": "2025-02-01T00:00:00Z"},
		}}},
	}}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := json.NewEncoder(w).Encode(fixture); err != nil {
			t.Errorf("encode fixture: %v", err)
		}
	}))
	defer server.Close()
	shards, err := FetchShards(context.Background(), NewHTTPClient(), server.URL, now)
	if err != nil {
		t.Fatalf("FetchShards: %v", err)
	}
	if len(shards) != 1 || shards[0].Provider != "google" {
		t.Fatalf("shards = %#v", shards)
	}
}

func TestShardSlugUsesWorkflowSafeNames(t *testing.T) {
	t.Parallel()
	for _, value := range []string{"Google Argon2026h2", "Let's Encrypt/Oak 2026", "***"} {
		slug := shardSlug(value, "google", 1)
		if slug == "" {
			t.Fatalf("slug for %q is empty", value)
		}
		for _, r := range slug {
			allowed := (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '_' || r == '-'
			if !allowed {
				t.Fatalf("slug %q contains unsafe rune %q", slug, r)
			}
		}
	}
}
