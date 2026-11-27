package ui

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"gpt-share-scout/internal/evaluate"
)

func TestValidateLoopbackAddr(t *testing.T) {
	if err := ValidateLoopbackAddr("127.0.0.1:0"); err != nil {
		t.Fatalf("expected 127.0.0.1:0 to be valid: %v", err)
	}
	if err := ValidateLoopbackAddr("localhost:8787"); err != nil {
		t.Fatalf("expected localhost:8787 to be valid: %v", err)
	}
	if err := ValidateLoopbackAddr("0.0.0.0:8787"); err == nil {
		t.Fatal("expected 0.0.0.0:8787 to be rejected")
	}
}

func TestUIServerStartStopAndState(t *testing.T) {
	started := make(chan struct{})
	runner := func(ctx context.Context, cfg RunConfig, tracker *Tracker) error {
		tracker.WorkerEnter()
		defer tracker.WorkerLeave()
		tracker.RecordResult(evaluate.Result{
			Hostname: "shop.example.com",
			Origin:   "https://shop.example.com",
			Verdict:  evaluate.VerdictPublicPurchaseCandidate,
			Reason:   "confirmed_public_purchase",
			Evidence: evaluate.Evidence{BackendVersion: "20261127140856", Theme: "laike"},
		})
		tracker.RecordResult(evaluate.Result{
			Hostname: "cf.example.com",
			Origin:   "https://cf.example.com",
			Verdict:  evaluate.VerdictWAF,
			Reason:   "cloudflare_challenge",
		})
		close(started)
		<-ctx.Done()
		return ctx.Err()
	}

	srv := NewServer(runner, "prober.db")
	ts := httptest.NewServer(srv.Handler(context.Background()))
	defer ts.Close()

	// 1. Index page renders embedded HTML.
	resp, err := ts.Client().Get(ts.URL + "/")
	if err != nil {
		t.Fatalf("GET /: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET / status=%d", resp.StatusCode)
	}

	// 2. Start run via POST /api/start.
	body := bytes.NewBufferString(`{"input":"sample.jsonl.zst","db":"prober.db","concurrency":8}`)
	startResp, err := ts.Client().Post(ts.URL+"/api/start", "application/json", body)
	if err != nil {
		t.Fatalf("POST /api/start: %v", err)
	}
	defer func() { _ = startResp.Body.Close() }()
	if startResp.StatusCode != http.StatusAccepted {
		t.Fatalf("POST /api/start status=%d", startResp.StatusCode)
	}

	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for mock runner to record results")
	}

	// 3. Check /api/state reflects live counts and recent hits.
	stateResp, err := ts.Client().Get(ts.URL + "/api/state")
	if err != nil {
		t.Fatalf("GET /api/state: %v", err)
	}
	defer func() { _ = stateResp.Body.Close() }()
	var snap Snapshot
	if err := json.NewDecoder(stateResp.Body).Decode(&snap); err != nil {
		t.Fatalf("decode state: %v", err)
	}
	if !snap.Running || snap.PublicPurchaseCandidate != 1 || snap.WAF != 1 || len(snap.Recent) != 2 {
		t.Fatalf("unexpected snapshot: %+v", snap)
	}

	// 4. Stop run gracefully via POST /api/stop.
	stopResp, err := ts.Client().Post(ts.URL+"/api/stop", "application/json", strings.NewReader(""))
	if err != nil {
		t.Fatalf("POST /api/stop: %v", err)
	}
	defer func() { _ = stopResp.Body.Close() }()
	if stopResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /api/stop status=%d", stopResp.StatusCode)
	}
}
