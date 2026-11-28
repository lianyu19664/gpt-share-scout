package zonefilter

import (
	"fmt"
	"path/filepath"
	"testing"
)

func TestBuildSaveLoadAndAccuracy(t *testing.T) {
	t.Parallel()

	const n = 50000
	hashes := make([]uint64, n)
	for i := 0; i < n; i++ {
		hashes[i] = HashApex(fmt.Sprintf("domain-%d.com", i))
	}
	// Inject duplicates to verify deduplication.
	hashes = append(hashes, hashes[0], hashes[10], hashes[n-1])

	f, err := Build(hashes, []string{"com", "net", "ORG"})
	if err != nil {
		t.Fatalf("Build failed: %v", err)
	}

	path := filepath.Join(t.TempDir(), "zones.bff")
	if err := f.Save(path); err != nil {
		t.Fatalf("Save failed: %v", err)
	}
	loaded, err := Load(path)
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}

	if !loaded.IsCoveredTLD("com") || !loaded.IsCoveredTLD("org") || loaded.IsCoveredTLD("xyz") {
		t.Fatalf("unexpected covered TLD lookups")
	}

	// Zero false negatives.
	for i := 0; i < n; i++ {
		if !loaded.ContainsApex(fmt.Sprintf("domain-%d.com", i)) {
			t.Fatalf("false negative for domain-%d.com", i)
		}
	}

	// False positive rate should be ~0.0015% (well under 0.1%).
	falsePos := 0
	const trials = 50000
	for i := 0; i < trials; i++ {
		if loaded.ContainsApex(fmt.Sprintf("absent-%d.com", i)) {
			falsePos++
		}
	}
	if falsePos > 50 {
		t.Fatalf("false positive count %d/%d exceeds threshold", falsePos, trials)
	}
}

func TestBuildEmptyFilter(t *testing.T) {
	t.Parallel()
	f, err := Build(nil, []string{"com"})
	if err != nil {
		t.Fatalf("Build empty failed: %v", err)
	}
	path := filepath.Join(t.TempDir(), "empty.bff")
	if err := f.Save(path); err != nil {
		t.Fatalf("Save empty failed: %v", err)
	}
	loaded, err := Load(path)
	if err != nil {
		t.Fatalf("Load empty failed: %v", err)
	}
	if !loaded.IsCoveredTLD("com") || loaded.IsCoveredTLD("io") {
		t.Fatalf("unexpected covered TLD in empty filter")
	}
}
