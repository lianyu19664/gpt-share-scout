// Package zonefilter implements a zero-dependency, pure-Go 16-bit Binary Fuse
// static membership filter for O(1) in-memory CZDS apex pruning.
package zonefilter

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"hash/fnv"
	"io"
	"math"
	"math/bits"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"
)

var fileMagic = [4]byte{'Z', 'B', 'F', '1'}

// Filter is an immutable, concurrency-safe 16-bit Binary Fuse filter paired
// with the set of covered TLDs from a CZDS snapshot.
type Filter struct {
	Seed               uint64
	SegmentLength      uint32
	SegmentLengthMask  uint32
	SegmentCount       uint32
	SegmentCountLength uint32
	Fingerprints       []uint16
	CoveredTLDs        map[string]struct{}
}

// HashApex computes the canonical 64-bit hash of a normalized apex domain.
func HashApex(apex string) uint64 {
	h := fnv.New64a()
	_, _ = h.Write([]byte(strings.ToLower(strings.TrimSpace(apex))))
	return h.Sum64()
}

// Build constructs a 16-bit Binary Fuse filter from a slice of 64-bit apex
// hashes and a list of covered TLDs. Duplicate hashes are deduplicated
// automatically before peeling.
func Build(hashes []uint64, coveredTLDs []string) (*Filter, error) {
	start := time.Now()
	covered := make(map[string]struct{}, len(coveredTLDs))
	for _, tld := range coveredTLDs {
		norm := strings.ToLower(strings.TrimSpace(tld))
		if norm != "" {
			covered[norm] = struct{}{}
		}
	}

	keys := deduplicateUint64(hashes)
	if len(keys) == 0 {
		return &Filter{
			SegmentLength:      4,
			SegmentLengthMask:  3,
			SegmentCount:       1,
			SegmentCountLength: 4,
			Fingerprints:       make([]uint16, 12),
			CoveredTLDs:        covered,
		}, nil
	}

	size := uint64(len(keys))
	segLen := calculateSegmentLength(size)
	if segLen > 262144 {
		segLen = 262144
	}
	segLenMask := segLen - 1
	sizeFactor := calculateSizeFactor(size)
	capacity := uint32(0)
	if size > 1 {
		capacity = uint32(math.Round(float64(size) * sizeFactor))
	}
	initSegCount := (capacity+segLen-1)/segLen - 2
	if int32(initSegCount) < 1 {
		initSegCount = 1
	}
	arrayLen := (initSegCount + 2) * segLen
	segCount := (arrayLen+segLen-1)/segLen - 2
	if int32(segCount) < 1 {
		segCount = 1
	}
	arrayLen = (segCount + 2) * segLen
	segCountLen := segCount * segLen

	f := &Filter{
		SegmentLength:      segLen,
		SegmentLengthMask:  segLenMask,
		SegmentCount:       segCount,
		SegmentCountLength: segCountLen,
		Fingerprints:       make([]uint16, arrayLen),
		CoveredTLDs:        covered,
	}

	reverseOrder := make([]uint64, size+1)
	reverseH := make([]uint8, size)
	t2count := make([]uint8, arrayLen)
	t2hash := make([]uint64, arrayLen)
	alone := make([]uint32, arrayLen)
	startPos := make([]uint32, segCount+3)

	var seed uint64 = 0x726b2b9d438b9d4d
	const maxAttempts = 64
	for attempt := 0; attempt < maxAttempts; attempt++ {
		seed = splitMix64(&seed)
		f.Seed = seed

		clear(t2count)
		clear(t2hash)

		// Bucket keys by segment for cache-friendly peeling.
		for i := range startPos {
			startPos[i] = 0
		}
		for _, k := range keys {
			h := mix64(k, seed)
			h0, h1, h2 := f.getHashes(h)
			t2count[h0] += 4
			t2hash[h0] ^= h
			t2count[h1] += 4
			t2count[h1] ^= 1
			t2hash[h1] ^= h
			t2count[h2] += 4
			t2count[h2] ^= 2
			t2hash[h2] ^= h
		}

		aloneSize := 0
		for i := uint32(0); i < arrayLen; i++ {
			if (t2count[i] >> 2) == 1 {
				alone[aloneSize] = i
				aloneSize++
			}
		}

		stackSize := uint64(0)
		for aloneSize > 0 {
			aloneSize--
			idx := alone[aloneSize]
			if (t2count[idx] >> 2) != 1 {
				continue
			}
			hash := t2hash[idx]
			found := t2count[idx] & 3
			reverseH[stackSize] = found
			reverseOrder[stackSize] = hash
			stackSize++

			h0, h1, h2 := f.getHashes(hash)
			if found != 0 {
				t2hash[h0] ^= hash
				t2count[h0] -= 4
				if (t2count[h0] >> 2) == 1 {
					alone[aloneSize] = h0
					aloneSize++
				}
			}
			if found != 1 {
				t2hash[h1] ^= hash
				t2count[h1] -= 4
				t2count[h1] ^= 1
				if (t2count[h1] >> 2) == 1 {
					alone[aloneSize] = h1
					aloneSize++
				}
			}
			if found != 2 {
				t2hash[h2] ^= hash
				t2count[h2] -= 4
				t2count[h2] ^= 2
				if (t2count[h2] >> 2) == 1 {
					alone[aloneSize] = h2
					aloneSize++
				}
			}
		}

		if stackSize != size {
			continue
		}

		clear(f.Fingerprints)
		for i := int64(stackSize) - 1; i >= 0; i-- {
			hash := reverseOrder[i]
			fp := fingerprint16(hash)
			h0, h1, h2 := f.getHashes(hash)
			switch reverseH[i] {
			case 0:
				f.Fingerprints[h0] = fp ^ f.Fingerprints[h1] ^ f.Fingerprints[h2]
			case 1:
				f.Fingerprints[h1] = fp ^ f.Fingerprints[h0] ^ f.Fingerprints[h2]
			default:
				f.Fingerprints[h2] = fp ^ f.Fingerprints[h0] ^ f.Fingerprints[h1]
			}
		}
		// Release peeling scratch buffers before returning.
		t2count = nil
		t2hash = nil
		alone = nil
		reverseOrder = nil
		reverseH = nil
		var ms runtime.MemStats
		runtime.ReadMemStats(&ms)
		fmt.Fprintf(os.Stderr, "zonefilter: built Binary Fuse16 for %d unique apexes (%d covered TLDs, %d fingerprints, %.1f MiB alloc) in %s\n",
			size, len(covered), len(f.Fingerprints), float64(ms.Alloc)/(1024*1024), time.Since(start).Round(time.Millisecond))
		return f, nil
	}
	return nil, fmt.Errorf("zonefilter: failed to construct Binary Fuse16 filter after %d attempts for %d keys", maxAttempts, size)
}

// IsCoveredTLD reports whether tld is present in the CZDS covered TLD set.
func (f *Filter) IsCoveredTLD(tld string) bool {
	if f == nil || len(f.CoveredTLDs) == 0 {
		return false
	}
	_, ok := f.CoveredTLDs[strings.ToLower(strings.TrimSpace(tld))]
	return ok
}

// ContainsApex reports whether apex is likely present in the CZDS apex set
// (0% false negatives, ~0.0015% false positives).
func (f *Filter) ContainsApex(apex string) bool {
	if f == nil || len(f.Fingerprints) == 0 {
		return false
	}
	return f.ContainsHash(HashApex(apex))
}

// ContainsHash reports whether a pre-hashed apex key is present in the filter.
func (f *Filter) ContainsHash(keyHash uint64) bool {
	if f == nil || len(f.Fingerprints) == 0 {
		return false
	}
	h := mix64(keyHash, f.Seed)
	fp := fingerprint16(h)
	h0, h1, h2 := f.getHashes(h)
	return fp == (f.Fingerprints[h0] ^ f.Fingerprints[h1] ^ f.Fingerprints[h2])
}

// Save writes the filter to disk in the compact binary ZBF1 format.
func (f *Filter) Save(path string) (retErr error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return fmt.Errorf("create filter directory: %w", err)
	}
	file, err := os.Create(path)
	if err != nil {
		return fmt.Errorf("create filter file %q: %w", path, err)
	}
	defer func() {
		if closeErr := file.Close(); closeErr != nil && retErr == nil {
			retErr = fmt.Errorf("close filter file %q: %w", path, closeErr)
		}
	}()
	w := bufio.NewWriterSize(file, 512*1024)
	if _, err := w.Write(fileMagic[:]); err != nil {
		return err
	}
	var hdr [28]byte
	binary.LittleEndian.PutUint64(hdr[0:8], f.Seed)
	binary.LittleEndian.PutUint32(hdr[8:12], f.SegmentLength)
	binary.LittleEndian.PutUint32(hdr[12:16], f.SegmentLengthMask)
	binary.LittleEndian.PutUint32(hdr[16:20], f.SegmentCount)
	binary.LittleEndian.PutUint32(hdr[20:24], f.SegmentCountLength)
	binary.LittleEndian.PutUint32(hdr[24:28], uint32(len(f.CoveredTLDs)))
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	tlds := make([]string, 0, len(f.CoveredTLDs))
	for tld := range f.CoveredTLDs {
		tlds = append(tlds, tld)
	}
	sort.Strings(tlds)
	var lenBuf [4]byte
	for _, tld := range tlds {
		binary.LittleEndian.PutUint32(lenBuf[:], uint32(len(tld)))
		if _, err := w.Write(lenBuf[:]); err != nil {
			return err
		}
		if _, err := w.WriteString(tld); err != nil {
			return err
		}
	}
	binary.LittleEndian.PutUint32(lenBuf[:], uint32(len(f.Fingerprints)))
	if _, err := w.Write(lenBuf[:]); err != nil {
		return err
	}
	// Write fingerprints in chunks to avoid huge allocations.
	chunk := make([]byte, 64*1024)
	for i := 0; i < len(f.Fingerprints); {
		n := len(f.Fingerprints) - i
		if n > len(chunk)/2 {
			n = len(chunk) / 2
		}
		for j := 0; j < n; j++ {
			binary.LittleEndian.PutUint16(chunk[j*2:j*2+2], f.Fingerprints[i+j])
		}
		if _, err := w.Write(chunk[:n*2]); err != nil {
			return err
		}
		i += n
	}
	return w.Flush()
}

// Load reads a ZBF1 Binary Fuse16 filter from disk.
func Load(path string) (filter *Filter, retErr error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open filter file %q: %w", path, err)
	}
	defer func() {
		if closeErr := file.Close(); closeErr != nil && retErr == nil {
			retErr = fmt.Errorf("close filter file %q: %w", path, closeErr)
		}
	}()
	r := bufio.NewReaderSize(file, 512*1024)
	var magic [4]byte
	if _, err := io.ReadFull(r, magic[:]); err != nil {
		return nil, fmt.Errorf("read filter magic: %w", err)
	}
	if magic != fileMagic {
		return nil, fmt.Errorf("invalid filter magic %q", string(magic[:]))
	}
	var hdr [28]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, fmt.Errorf("read filter header: %w", err)
	}
	f := &Filter{
		Seed:               binary.LittleEndian.Uint64(hdr[0:8]),
		SegmentLength:      binary.LittleEndian.Uint32(hdr[8:12]),
		SegmentLengthMask:  binary.LittleEndian.Uint32(hdr[12:16]),
		SegmentCount:       binary.LittleEndian.Uint32(hdr[16:20]),
		SegmentCountLength: binary.LittleEndian.Uint32(hdr[20:24]),
	}
	tldCount := binary.LittleEndian.Uint32(hdr[24:28])
	f.CoveredTLDs = make(map[string]struct{}, tldCount)
	var lenBuf [4]byte
	for i := uint32(0); i < tldCount; i++ {
		if _, err := io.ReadFull(r, lenBuf[:]); err != nil {
			return nil, fmt.Errorf("read TLD length: %w", err)
		}
		n := binary.LittleEndian.Uint32(lenBuf[:])
		if n > 1024 {
			return nil, fmt.Errorf("TLD length %d exceeds limit", n)
		}
		b := make([]byte, n)
		if _, err := io.ReadFull(r, b); err != nil {
			return nil, fmt.Errorf("read TLD: %w", err)
		}
		f.CoveredTLDs[string(b)] = struct{}{}
	}
	if _, err := io.ReadFull(r, lenBuf[:]); err != nil {
		return nil, fmt.Errorf("read fingerprints length: %w", err)
	}
	fpLen := binary.LittleEndian.Uint32(lenBuf[:])
	f.Fingerprints = make([]uint16, fpLen)
	chunk := make([]byte, 64*1024)
	for i := uint32(0); i < fpLen; {
		n := fpLen - i
		if n > uint32(len(chunk)/2) {
			n = uint32(len(chunk) / 2)
		}
		if _, err := io.ReadFull(r, chunk[:n*2]); err != nil {
			return nil, fmt.Errorf("read fingerprints: %w", err)
		}
		for j := uint32(0); j < n; j++ {
			f.Fingerprints[i+j] = binary.LittleEndian.Uint16(chunk[j*2 : j*2+2])
		}
		i += n
	}
	return f, nil
}

func (f *Filter) getHashes(h uint64) (uint32, uint32, uint32) {
	hi, _ := bits.Mul64(h, uint64(f.SegmentCountLength))
	h0 := uint32(hi)
	h1 := h0 + f.SegmentLength
	h2 := h1 + f.SegmentLength
	h1 ^= uint32(h>>18) & f.SegmentLengthMask
	h2 ^= uint32(h) & f.SegmentLengthMask
	return h0, h1, h2
}

func fingerprint16(h uint64) uint16 {
	return uint16(h ^ (h >> 32))
}

func mix64(key, seed uint64) uint64 {
	h := key + seed
	h = (h ^ (h >> 30)) * 0xbf58476d1ce4e5b9
	h = (h ^ (h >> 27)) * 0x94d049bb133111eb
	return h ^ (h >> 31)
}

func splitMix64(state *uint64) uint64 {
	*state += 0x9e3779b97f4a7c15
	z := *state
	z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9
	z = (z ^ (z >> 27)) * 0x94d049bb133111eb
	return z ^ (z >> 31)
}

func calculateSegmentLength(size uint64) uint32 {
	if size == 0 {
		return 4
	}
	exp := uint(math.Floor(math.Log(float64(size))/math.Log(3.33) + 2.25))
	if exp < 2 {
		return 4
	}
	if exp > 18 {
		return 1 << 18
	}
	return uint32(1) << exp
}

func calculateSizeFactor(size uint64) float64 {
	if size < 2 {
		return 1.125
	}
	return math.Max(1.125, 0.875+0.25*math.Max(1.0, math.Log(1000000.0)/math.Log(float64(size))))
}

func deduplicateUint64(in []uint64) []uint64 {
	if len(in) <= 1 {
		return append([]uint64(nil), in...)
	}
	out := append([]uint64(nil), in...)
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	w := 1
	for i := 1; i < len(out); i++ {
		if out[i] != out[w-1] {
			out[w] = out[i]
			w++
		}
	}
	return out[:w]
}
