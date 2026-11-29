package probe

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"

	"gpt-share-scout/internal/evaluate"
)

func TestProbeSessionFastTruncateWAFAndSafeHeaders(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/frontend-api/getConfig", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Header().Set("Set-Cookie", "secret=must_not_store")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("<html>" + strings.Repeat("x", 16*1024) + "</html>"))
	})
	mux.HandleFunc("/waf", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cf-Mitigated", "challenge")
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte("<html><title>Just a moment...</title></html>"))
	})
	mux.HandleFunc("/cross-redirect", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://evil-other-domain.example.org/foo", http.StatusFound)
	})

	srv := httptest.NewTLSServer(mux)
	defer srv.Close()

	cfg := DefaultConfig()
	cfg.AllowLoopback = true
	cfg.TLSClientConfig = srv.Client().Transport.(*http.Transport).TLSClientConfig.Clone()

	client, err := NewClient(cfg)
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}
	if !client.IsCDNAddress(netip.MustParseAddr("104.16.1.1")) {
		t.Fatal("expected Cloudflare IP to be CDN-exempt")
	}
	if client.IsCDNAddress(netip.MustParseAddr("93.184.216.34")) {
		t.Fatal("expected regular IP not to be CDN-exempt")
	}

	sess, err := client.NewSession(context.Background(), "127.0.0.1", srv.URL)
	if err != nil {
		t.Fatalf("NewSession failed: %v", err)
	}
	defer sess.Close()

	// 1. Non-JSON body > 4 KiB must truncate at 4 KiB and drop Set-Cookie.
	resp, err := sess.Fetch(context.Background(), "/frontend-api/getConfig", true)
	if err != nil {
		t.Fatalf("Fetch getConfig failed: %v", err)
	}
	if !resp.Truncated || len(resp.Body) != fastTruncateLimit {
		t.Fatalf("expected 4 KiB fast truncation, got truncated=%v len=%d", resp.Truncated, len(resp.Body))
	}
	if _, leaked := resp.Headers["Set-Cookie"]; leaked {
		t.Fatal("Set-Cookie header must never be retained")
	}

	// 2. Cloudflare challenge must classify as KindWAFChallenge.
	wafResp, err := sess.Fetch(context.Background(), "/waf", true)
	if err != nil {
		t.Fatalf("Fetch /waf failed: %v", err)
	}
	if wafResp.Kind != evaluate.KindWAFChallenge {
		t.Fatalf("got kind %s, want %s", wafResp.Kind, evaluate.KindWAFChallenge)
	}

	// 3. Cross-apex redirect must be blocked.
	if _, err := sess.Fetch(context.Background(), "/cross-redirect", false); err == nil {
		t.Fatal("expected cross-apex redirect to fail")
	}
}

func TestNewSessionAcceptsProvenanceOrigin(t *testing.T) {
	client, err := NewClient(Config{AllowLoopback: true})
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}
	sess, err := client.NewSession(context.Background(), "localhost", "ct")
	if err != nil {
		t.Fatalf("NewSession with origin='ct' failed: %v", err)
	}
	defer sess.Close()
	if sess.baseURL.String() != "https://localhost" {
		t.Fatalf("baseURL = %q, want https://localhost", sess.baseURL.String())
	}
}
