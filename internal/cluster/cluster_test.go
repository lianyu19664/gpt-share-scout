package cluster

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gpt-share-scout/internal/evaluate"
	"gpt-share-scout/internal/store"
)

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	return string(b)
}

func TestReadRecordsDeduplicateClusterAndExport(t *testing.T) {
	dir := t.TempDir()
	f1 := filepath.Join(dir, "part_00.jsonl")
	f2 := filepath.Join(dir, "part_01.jsonl")

	recMain := store.ExportRecord{
		Hostname:       "main.ai.example",
		Origin:         "https://main.ai.example",
		Verdict:        string(evaluate.VerdictPublicPurchaseCandidate),
		BackendVersion: "20261130110535",
		EvidenceJSON: mustJSON(t, evaluate.Evidence{
			SiteName:                "MainAI",
			PaymentOpen:             true,
			HasFaka:                 true,
			FakaURL:                 "https://shop.main.example",
			ChatGPTTier:             "Pro",
			ProEvidence:             "car+plan",
			UsageLevel:              "High",
			UsageScore:              100,
			ChatGPTProCarOnline:     5,
			ChatGPTProCarWithUsage:  5,
			ChatGPTProCarCount:      5,
			ChatGPTProDailyPrice:    6.5,
			ChatGPTProDailyPlanDays: 30,
			CarPoolHash:             "pool_abc",
			OriginIP:                "203.0.113.10",
		}),
	}
	recProxy := store.ExportRecord{
		Hostname:       "mirror.ai.example",
		Origin:         "https://mirror.ai.example",
		Verdict:        string(evaluate.VerdictPublicPurchaseCandidate),
		BackendVersion: "20261130110535",
		EvidenceJSON: mustJSON(t, evaluate.Evidence{
			SiteName:               "MirrorAI",
			IsProxy:                true,
			ChatGPTTier:            "Pro",
			ProEvidence:            "car_online",
			UsageLevel:             "High",
			UsageScore:             100,
			ChatGPTProCarOnline:    5,
			ChatGPTProCarWithUsage: 5,
			ChatGPTProCarCount:     5,
			CarPoolHash:            "pool_abc",
		}),
	}
	recSolo := store.ExportRecord{
		Hostname:       "plusonly.example",
		Origin:         "https://plusonly.example",
		Verdict:        string(evaluate.VerdictPublicPurchaseCandidate),
		BackendVersion: "20261127140856",
		EvidenceJSON: mustJSON(t, evaluate.Evidence{
			SiteName:    "PlusOnly",
			ChatGPTTier: "Plus",
			UsageLevel:  "Medium",
			UsageScore:  60,
		}),
	}

	if err := os.WriteFile(f1, []byte(mustJSON(t, recProxy)+"\n"+mustJSON(t, recSolo)+"\n"), 0o600); err != nil {
		t.Fatalf("write f1: %v", err)
	}
	if err := os.WriteFile(f2, []byte(mustJSON(t, recMain)+"\n"+mustJSON(t, recProxy)+"\n"), 0o600); err != nil {
		t.Fatalf("write f2: %v", err)
	}

	files, err := ResolveInputFiles(dir)
	if err != nil {
		t.Fatalf("ResolveInputFiles: %v", err)
	}
	records, totalRows, err := ReadRecords(context.Background(), files, "")
	if err != nil {
		t.Fatalf("ReadRecords: %v", err)
	}
	if totalRows != 4 || len(records) != 3 {
		t.Fatalf("got totalRows=%d unique=%d, want 4 and 3", totalRows, len(records))
	}

	groups := BuildClusters(records, "")
	if len(groups) != 2 {
		t.Fatalf("expected 2 backend clusters, got %d", len(groups))
	}
	if groups[0].Representative.Raw.Hostname != "main.ai.example" {
		t.Fatalf("expected non-proxy main.ai.example as representative, got %s", groups[0].Representative.Raw.Hostname)
	}
	if len(groups[0].Members) != 2 {
		t.Fatalf("expected 2 members in C01, got %d", len(groups[0].Members))
	}

	var mergedBuf, clusteredBuf, proBuf bytes.Buffer
	if err := WriteMergedJSONL(&mergedBuf, records); err != nil {
		t.Fatalf("WriteMergedJSONL: %v", err)
	}
	if err := WriteClusteredCSV(&clusteredBuf, groups); err != nil {
		t.Fatalf("WriteClusteredCSV: %v", err)
	}
	if err := WriteUniqueProCSV(&proBuf, groups); err != nil {
		t.Fatalf("WriteUniqueProCSV: %v", err)
	}
	if !strings.Contains(clusteredBuf.String(), "车池指纹") || !strings.Contains(clusteredBuf.String(), "同源镜像/分销") {
		t.Fatalf("clustered CSV missing expected clustering fields: %s", clusteredBuf.String())
	}
	if !strings.Contains(clusteredBuf.String(), "购买方式") || !strings.Contains(proBuf.String(), "站内支付+外链发卡") || !strings.Contains(proBuf.String(), "https://shop.main.example") {
		t.Fatalf("missing purchase channel columns in CSV: %s", proBuf.String())
	}
	if !strings.Contains(proBuf.String(), "mirror.ai.example") || strings.Contains(proBuf.String(), "plusonly.example") {
		t.Fatalf("unique Pro CSV unexpected content: %s", proBuf.String())
	}
}
