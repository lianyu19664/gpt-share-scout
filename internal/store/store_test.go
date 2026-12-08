package store

import (
	"bytes"
	"context"
	"errors"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"gpt-share-scout/internal/evaluate"
)

func TestStoreSaveExportAndSkipUnknownOrWAF(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "prober.db")
	st, err := Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	defer func() {
		if err := st.Close(); err != nil {
			t.Errorf("Close failed: %v", err)
		}
	}()

	// Unknown must never be stored in results, but must be marked scanned.
	if err := st.SaveResult(ctx, evaluate.Result{
		Hostname: "unknown.example.com",
		Origin:   "https://unknown.example.com",
		Verdict:  evaluate.VerdictUnknown,
	}, false); err != nil {
		t.Fatalf("SaveResult unknown: %v", err)
	}
	scanned, err := st.IsScanned(ctx, "unknown.example.com")
	if err != nil || !scanned {
		t.Fatalf("expected unknown.example.com to be marked scanned, got scanned=%v err=%v", scanned, err)
	}

	// Store PublicPurchaseCandidate and WAF.
	if err := st.SaveResult(ctx, evaluate.Result{
		Hostname: "buy.example.com",
		Origin:   "https://buy.example.com",
		Verdict:  evaluate.VerdictPublicPurchaseCandidate,
		Reason:   "confirmed_public_purchase",
		Evidence: evaluate.Evidence{BackendVersion: "20261127140856", Theme: "laike"},
	}, false); err != nil {
		t.Fatalf("SaveResult candidate: %v", err)
	}
	if err := st.SaveResult(ctx, evaluate.Result{
		Hostname: "waf.example.com",
		Origin:   "https://waf.example.com",
		Verdict:  evaluate.VerdictWAF,
		Reason:   "cloudflare_challenge",
	}, false); err != nil {
		t.Fatalf("SaveResult waf: %v", err)
	}
	// When skipWAF is true, WAF should not be persisted into results.
	if err := st.SaveResult(ctx, evaluate.Result{
		Hostname: "waf-skipped.example.com",
		Origin:   "https://waf-skipped.example.com",
		Verdict:  evaluate.VerdictWAF,
		Reason:   "cloudflare_challenge",
	}, true); err != nil {
		t.Fatalf("SaveResult waf skipped: %v", err)
	}

	var jsonlBuf bytes.Buffer
	if err := st.Export(ctx, &jsonlBuf, "jsonl", ""); err != nil {
		t.Fatalf("Export jsonl: %v", err)
	}
	out := jsonlBuf.String()
	if strings.Contains(out, "unknown.example.com") || strings.Contains(out, "waf-skipped.example.com") {
		t.Fatalf("unexpected rows in export: %s", out)
	}
	if !strings.Contains(out, "buy.example.com") || !strings.Contains(out, "waf.example.com") {
		t.Fatalf("missing expected rows in export: %s", out)
	}

	var csvBuf bytes.Buffer
	if err := st.Export(ctx, &csvBuf, "csv", string(evaluate.VerdictWAF)); err != nil {
		t.Fatalf("Export csv WAF: %v", err)
	}
	csvOut := csvBuf.String()
	if !strings.Contains(csvOut, "waf.example.com") || strings.Contains(csvOut, "buy.example.com") {
		t.Fatalf("unexpected filtered CSV export: %s", csvOut)
	}
}

func TestStoreRetryQueueAndWSAENOBUFS(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "retry.db")
	st, err := Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	defer func() {
		if err := st.Close(); err != nil {
			t.Errorf("Close failed: %v", err)
		}
	}()

	if !IsWindowsNoBufs(syscall.Errno(10055)) {
		t.Fatal("expected syscall.Errno(10055) to be detected as WSAENOBUFS")
	}
	if !IsWindowsNoBufs(errors.New("connectex: WSAENOBUFS")) {
		t.Fatal("expected string WSAENOBUFS to be detected")
	}

	queued, err := st.ScheduleRetry(ctx, "retry.example.com", "https://retry.example.com", 0, 1*time.Millisecond, syscall.Errno(10055))
	if err != nil || !queued {
		t.Fatalf("ScheduleRetry attempt 0: queued=%v err=%v", queued, err)
	}
	due, err := st.ListDueRetries(ctx, time.Now().UTC().Add(5*time.Second), 10)
	if err != nil || len(due) != 1 || due[0].Attempt != 1 {
		t.Fatalf("unexpected due retries: %+v err=%v", due, err)
	}

	queued, err = st.ScheduleRetry(ctx, "retry.example.com", "https://retry.example.com", MaxRetryAttempts, 0, errors.New("timeout"))
	if err != nil || queued {
		t.Fatalf("expected exhausted retry to return queued=false, got queued=%v err=%v", queued, err)
	}
}

func TestStoreStatelessSkipProgressAndBatchRetries(t *testing.T) {
	ctx := context.Background()
	st, err := Open(ctx, filepath.Join(t.TempDir(), "stateless.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer func() { _ = st.Close() }()

	err = st.SaveResultsBatchOpts(ctx, []evaluate.Result{
		{Hostname: "noise.example", Origin: "https://noise.example", Verdict: evaluate.VerdictUnknown},
		{Hostname: "hit.example", Origin: "https://hit.example", Verdict: evaluate.VerdictPublicPurchaseCandidate},
	}, true, true)
	if err != nil {
		t.Fatalf("SaveResultsBatchOpts: %v", err)
	}
	scanned, err := st.IsScanned(ctx, "noise.example")
	if err != nil || scanned {
		t.Fatalf("expected noise.example not recorded in scan_progress when skipProgress=true, got (%v, %v)", scanned, err)
	}

	err = st.ScheduleRetriesBatch(ctx, []RetryRequest{
		{Hostname: "r1.example", Origin: "https://r1.example", Attempt: 0, RetryAfter: 1 * time.Second, Cause: errors.New("timeout")},
		{Hostname: "r2.example", Origin: "https://r2.example", Attempt: MaxRetryAttempts, Cause: errors.New("exhausted")},
	})
	if err != nil {
		t.Fatalf("ScheduleRetriesBatch: %v", err)
	}
	due, err := st.ListDueRetries(ctx, time.Now().UTC().Add(10*time.Second), 10)
	if err != nil {
		t.Fatalf("ListDueRetries: %v", err)
	}
	if len(due) != 1 || due[0].Hostname != "r1.example" || due[0].Attempt != 1 {
		t.Fatalf("unexpected due retries: %+v", due)
	}
}
