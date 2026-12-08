package model

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestJSONLZstdRoundTrip(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "candidates.jsonl.zst")
	writer, err := NewJSONLZstdWriter(context.Background(), path)
	if err != nil {
		t.Fatalf("create writer: %v", err)
	}
	want := Candidate{
		Hostname: "WWW.Example.com",
		Origin:   "test-log",
		CtEvidence: &CtEvidence{
			LogURL:     "https://ct.example/log",
			EntryIndex: 42,
			NotBefore:  time.Date(2026, time.January, 2, 3, 4, 5, 0, time.UTC),
			NotAfter:   time.Date(2027, time.January, 2, 3, 4, 5, 0, time.UTC),
		},
	}
	if err := writer.Write(context.Background(), want); err != nil {
		t.Fatalf("write candidate: %v", err)
	}
	if err := writer.Close(); err != nil {
		t.Fatalf("close writer: %v", err)
	}

	reader, err := NewJSONLZstdReader(context.Background(), path)
	if err != nil {
		t.Fatalf("create reader: %v", err)
	}
	var got Candidate
	read, err := reader.Next(context.Background(), &got)
	if err != nil {
		t.Fatalf("read candidate: %v", err)
	}
	if !read {
		t.Fatal("expected one candidate")
	}
	if got.Hostname != want.Hostname || got.Origin != want.Origin {
		t.Fatalf("candidate mismatch: got %#v want %#v", got, want)
	}
	if got.CtEvidence == nil || got.CtEvidence.EntryIndex != want.CtEvidence.EntryIndex || !got.CtEvidence.NotAfter.Equal(want.CtEvidence.NotAfter) {
		t.Fatalf("CT evidence mismatch: got %#v want %#v", got.CtEvidence, want.CtEvidence)
	}
	read, err = reader.Next(context.Background(), &got)
	if err != nil {
		t.Fatalf("read end of stream: %v", err)
	}
	if read {
		t.Fatal("expected clean end of stream")
	}
	if err := reader.Close(); err != nil {
		t.Fatalf("close reader: %v", err)
	}
	if err := reader.Close(); err != nil {
		t.Fatalf("second close reader: %v", err)
	}
}

func TestJSONLZstdContextAndMalformedInput(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	path := filepath.Join(t.TempDir(), "cancelled.jsonl.zst")
	if _, err := NewJSONLZstdWriter(ctx, path); err == nil {
		t.Fatal("expected cancelled writer creation to fail")
	}
	writer, err := NewJSONLZstdWriter(context.Background(), path)
	if err != nil {
		t.Fatalf("create writer: %v", err)
	}
	if err := writer.Write(ctx, Candidate{Hostname: "cancelled"}); err == nil {
		t.Fatal("expected cancelled write to fail")
	}
	if err := writer.Close(); err != nil {
		t.Fatalf("close writer: %v", err)
	}

	badPath := filepath.Join(t.TempDir(), "bad.jsonl.zst")
	badWriter, err := NewJSONLZstdWriter(context.Background(), badPath)
	if err != nil {
		t.Fatalf("create malformed fixture writer: %v", err)
	}
	if _, err := badWriter.buffer.WriteString("not-json\n"); err != nil {
		t.Fatalf("write malformed fixture: %v", err)
	}
	if err := badWriter.Close(); err != nil {
		t.Fatalf("close malformed fixture writer: %v", err)
	}
	reader, err := NewJSONLZstdReader(context.Background(), badPath)
	if err != nil {
		t.Fatalf("create malformed fixture reader: %v", err)
	}
	var candidate Candidate
	if _, err := reader.Next(context.Background(), &candidate); err == nil {
		t.Fatal("expected malformed JSON to fail")
	}
	if err := reader.Close(); err != nil {
		t.Fatalf("close malformed fixture reader: %v", err)
	}
}

func TestJSONLZstdReaderMissingFile(t *testing.T) {
	t.Parallel()
	_, err := NewJSONLZstdReader(context.Background(), filepath.Join(t.TempDir(), "missing.zst"))
	if err == nil {
		t.Fatal("expected missing input error")
	}
	if !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected wrapped not-exist error, got %v", err)
	}
}

func TestExtractJSONHostnameAndRawRoundTrip(t *testing.T) {
	cases := []struct {
		line string
		want string
		ok   bool
	}{
		{`{"hostname":"ai.example.com","origin":"https://ai.example.com"}`, "ai.example.com", true},
		{`{"origin":"https://x.test","hostname" : "sub-1.gpt.io"}`, "sub-1.gpt.io", true},
		{`{"hostname":"escaped\u002eexample.com"}`, "", false},
		{`{"origin":"https://no-host.example.com"}`, "", false},
	}
	for _, tc := range cases {
		got, ok := ExtractJSONHostname([]byte(tc.line))
		if ok != tc.ok || got != tc.want {
			t.Fatalf("ExtractJSONHostname(%s) = (%q, %v), want (%q, %v)", tc.line, got, ok, tc.want, tc.ok)
		}
	}

	dir := t.TempDir()
	path := filepath.Join(dir, "raw.jsonl.zst")
	ctx := context.Background()
	w, err := NewJSONLZstdWriter(ctx, path)
	if err != nil {
		t.Fatalf("NewJSONLZstdWriter: %v", err)
	}
	raw1 := `{"hostname":"one.ai.test","origin":"https://one.ai.test"}`
	if err := w.WriteRaw(ctx, []byte(raw1)); err != nil {
		t.Fatalf("WriteRaw: %v", err)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("Close writer: %v", err)
	}
	r, err := NewJSONLZstdReader(ctx, path)
	if err != nil {
		t.Fatalf("NewJSONLZstdReader: %v", err)
	}
	line, ok, err := r.NextRaw(ctx)
	if err != nil || !ok {
		t.Fatalf("NextRaw = (%q, %v, %v), want ok", string(line), ok, err)
	}
	if string(line) != raw1 {
		t.Fatalf("got raw %q, want %q", string(line), raw1)
	}
	if err := r.Close(); err != nil {
		t.Fatalf("Close reader: %v", err)
	}
}
