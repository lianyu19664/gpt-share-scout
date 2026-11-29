// Package ct reads static Certificate Transparency tiles and prunes certificates
// into hostname candidates without issuing DNS queries.
package ct

import (
	"bufio"
	"bytes"
	"context"
	"crypto/x509"
	"embed"
	"encoding/binary"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/publicsuffix"
	"gpt-share-scout/internal/model"
	"gpt-share-scout/internal/zonefilter"
)

//go:embed sql/join.sql sql/intersect_zones.sql
var sqlTemplates embed.FS

const (
	defaultTimeout        = 30 * time.Second
	defaultTileWorkers    = 24
	maxTileResponseBytes  = 64 << 20
	maxInMemSeenHostnames = 4_000_000
	tileWidth             = 256
	poisonOID             = "1.3.6.1.4.1.11129.2.4.3"
)

var parkedSuffixes = []string{
	"sedoparking.com", "bodis.com", "dan.com", "afternic.com", "hugedomains.com",
	"parkingcrew.net", "dropcatch.com", "suspended-domain.com", "above.com",
	"uniregistrymarket.link", "eftydns.com", "undeveloped.com", "sav.com",
	"squadhelp.com", "atom.com", "brandbucket.com", "porkbun.com", "parklogic.com",
	"rookdns.com", "ztomy.com", "voodoo.com", "cashparking.com", "domaincontrol.com",
	"fabulous.com", "namebrightdns.com", "snapnames.com", "namejet.com", "dynadot.com",
	"parked.com", "sedo.com",
}

var cloudSuffixes = []string{"amazonaws.com", "cloudfront.net", "azurewebsites.net", "googleusercontent.com",
	"pages.dev", "workers.dev", "vercel.app", "herokuapp.com", "netlify.app",
	"render.com", "fly.dev", "github.io", "gitlab.io", "trafficmanager.net",
	"fastly.net", "akamaiedge.net",
}

var infraNoiseLabels = map[string]struct{}{
	"mail": {}, "smtp": {}, "imap": {}, "pop": {}, "pop3": {},
	"mx": {}, "mx1": {}, "mx2": {}, "mx3": {}, "mx4": {}, "mx5": {},
	"webmail": {}, "cpanel": {}, "whm": {}, "autodiscover": {}, "autoconfig": {},
	"cpcalendars": {}, "cpcontacts": {}, "ftp": {}, "sftp": {},
	"ns1": {}, "ns2": {}, "ns3": {}, "ns4": {}, "ns5": {}, "ns6": {}, "ns7": {}, "ns8": {}, "ns9": {},
	"dns": {}, "vpn": {}, "rdp": {}, "ssh": {},
}

// Config controls shard processing. A zero value uses production defaults.
type Config struct {
	HTTPClient        *http.Client
	DuckDBPath        string
	ZonesParquet      string
	ZonesFilter       string
	Now               time.Time
	Concurrency       int
	RequestTimeout    time.Duration
	MaxCertificates   int
	MaxTiles          int
	StartTile         uint64
	EndTile           uint64
	TreeSize          uint64
	HasRange          bool
	MinStartTile      uint64
	HasMinStart       bool
	DisableDuckDB     bool
	CoveredSuffixes   map[string]bool
	UncoveredSuffixes map[string]bool
}

// Shard identifies a static CT log shard.
type Shard struct {
	Name          string
	MonitoringURL string
	LogURL        string
	Provider      string
	LetsEncrypt   bool
}

// PlannedShard is a tile-range sub-shard planned for parallel matrix execution.
type PlannedShard struct {
	Name          string `json:"name"`
	LogURL        string `json:"log_url"`
	MonitoringURL string `json:"monitoring_url"`
	Provider      string `json:"provider"`
	StartTile     uint64 `json:"start_tile"`
	EndTile       uint64 `json:"end_tile"`
	TreeSize      uint64 `json:"tree_size"`
}

// LogWatermark tracks the highest scanned tree size and tile for a CT log.
type LogWatermark struct {
	MonitoringURL string    `json:"monitoring_url"`
	TreeSize      uint64    `json:"tree_size"`
	LastTile      uint64    `json:"last_tile"`
	UpdatedAt     time.Time `json:"updated_at"`
}

// WatermarkState persists incremental CT scan cursors across harvest runs.
type WatermarkState struct {
	Version   int                     `json:"version"`
	UpdatedAt time.Time               `json:"updated_at"`
	Logs      map[string]LogWatermark `json:"logs"`
}

// LoadWatermarkState reads a watermark state JSON file, returning an empty
// initialized state if the file does not exist.
func LoadWatermarkState(path string) (WatermarkState, error) {
	state := WatermarkState{Version: 1, Logs: make(map[string]LogWatermark)}
	if strings.TrimSpace(path) == "" {
		return state, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return state, nil
		}
		return WatermarkState{}, fmt.Errorf("read watermark state %q: %w", path, err)
	}
	if len(bytes.TrimSpace(data)) == 0 {
		return state, nil
	}
	if err := json.Unmarshal(data, &state); err != nil {
		return WatermarkState{}, fmt.Errorf("decode watermark state %q: %w", path, err)
	}
	if state.Logs == nil {
		state.Logs = make(map[string]LogWatermark)
	}
	if state.Version == 0 {
		state.Version = 1
	}
	return state, nil
}

// SaveWatermarkState writes a watermark state JSON file atomically.
func SaveWatermarkState(path string, state WatermarkState) error {
	if strings.TrimSpace(path) == "" {
		return nil
	}
	if state.Version == 0 {
		state.Version = 1
	}
	if state.Logs == nil {
		state.Logs = make(map[string]LogWatermark)
	}
	if state.UpdatedAt.IsZero() {
		state.UpdatedAt = time.Now().UTC()
	}
	data, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return fmt.Errorf("encode watermark state: %w", err)
	}
	if err := os.WriteFile(path, append(data, '\n'), 0o600); err != nil {
		return fmt.Errorf("write watermark state %q: %w", path, err)
	}
	return nil
}

// NextStartTile computes the inclusive starting tile for an incremental scan
// from a prior watermark. If the prior last tile was partial (TreeSize%256 != 0),
// it re-scans that trailing tile so newly appended certificates are not missed.
func NextStartTile(prev LogWatermark) uint64 {
	if prev.TreeSize == 0 {
		return 0
	}
	if prev.TreeSize%tileWidth != 0 {
		return prev.LastTile
	}
	return prev.LastTile + 1
}

// Checkpoint is a parsed static CT checkpoint.
type Checkpoint struct {
	TreeSize uint64
	RootHash []byte
	Raw      string
}

// TileEntry is a decoded C2SP static CT TileLeaf entry. Data is either a final
// leaf certificate or a precertificate entry.
type TileEntry struct {
	LocalIndex     uint64
	CertificateDER []byte
	Precertificate bool
	Timestamp      time.Time
}

// PlanShardRanges fetches a shard checkpoint, locates the lookback window's
// starting tile, and splits the tile range into sub-shards of at most
// tilesPerShard tiles each.
func PlanShardRanges(ctx context.Context, cfg Config, shard Shard, tilesPerShard uint64) ([]PlannedShard, error) {
	if ctx == nil {
		return nil, fmt.Errorf("plan shard ranges: nil context")
	}
	if shard.MonitoringURL == "" {
		return nil, fmt.Errorf("plan shard ranges: monitoring URL is empty")
	}
	client, err := explicitClient(cfg.HTTPClient, cfg.RequestTimeout)
	if err != nil {
		return nil, fmt.Errorf("plan shard ranges: %w", err)
	}
	checkpoint, err := FetchCheckpoint(ctx, client, shard.MonitoringURL)
	if err != nil {
		return nil, fmt.Errorf("plan shard ranges checkpoint: %w", err)
	}
	if checkpoint.TreeSize == 0 {
		return nil, nil
	}
	now := cfg.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	days := 200 * 24 * time.Hour
	if isLetsEncryptShard(shard) {
		days = 90 * 24 * time.Hour
	}
	lastTile := (checkpoint.TreeSize - 1) / tileWidth
	var firstTile uint64
	if cfg.HasMinStart {
		if cfg.MinStartTile > lastTile {
			return nil, nil
		}
		firstTile = cfg.MinStartTile
	} else {
		var found bool
		firstTile, found, err = findFirstTile(ctx, client, shard.MonitoringURL, lastTile, lastTile, checkpoint.TreeSize, now.Add(-days))
		if err != nil {
			return nil, fmt.Errorf("plan shard ranges find first tile: %w", err)
		}
		if !found {
			return nil, nil
		}
	}
	endTile := lastTile
	if cfg.MaxTiles > 0 {
		maxEnd := firstTile + uint64(cfg.MaxTiles) - 1
		if maxEnd < endTile {
			endTile = maxEnd
		}
	}
	return SplitTileRange(shard, checkpoint.TreeSize, firstTile, endTile, tilesPerShard), nil
}

// SplitTileRange divides [firstTile, endTile] into contiguous PlannedShards of
// at most tilesPerShard tiles each.
func SplitTileRange(shard Shard, treeSize, firstTile, endTile, tilesPerShard uint64) []PlannedShard {
	if firstTile > endTile || treeSize == 0 {
		return nil
	}
	total := endTile - firstTile + 1
	if tilesPerShard == 0 || total <= tilesPerShard {
		return []PlannedShard{{
			Name:          shard.Name,
			LogURL:        shard.LogURL,
			MonitoringURL: shard.MonitoringURL,
			Provider:      shard.Provider,
			StartTile:     firstTile,
			EndTile:       endTile,
			TreeSize:      treeSize,
		}}
	}
	parts := (total + tilesPerShard - 1) / tilesPerShard
	result := make([]PlannedShard, 0, parts)
	for i := uint64(0); i < parts; i++ {
		start := firstTile + i*tilesPerShard
		end := start + tilesPerShard - 1
		if end > endTile {
			end = endTile
		}
		result = append(result, PlannedShard{
			Name:          fmt.Sprintf("%s_p%02d", shard.Name, i+1),
			LogURL:        shard.LogURL,
			MonitoringURL: shard.MonitoringURL,
			Provider:      shard.Provider,
			StartTile:     start,
			EndTile:       end,
			TreeSize:      treeSize,
		})
	}
	return result
}

// ProcessShard fetches and prunes a shard, writing JSONL Zstandard output.
func ProcessShard(ctx context.Context, cfg Config, shard Shard, outPath string) (retErr error) {
	if ctx == nil {
		return fmt.Errorf("process shard: nil context")
	}
	if outPath == "" {
		return fmt.Errorf("process shard: output path is empty")
	}
	if shard.MonitoringURL == "" {
		return fmt.Errorf("process shard: monitoring URL is empty")
	}
	client, err := explicitClient(cfg.HTTPClient, cfg.RequestTimeout)
	if err != nil {
		return fmt.Errorf("process shard: %w", err)
	}
	treeSize := cfg.TreeSize
	if !cfg.HasRange || treeSize == 0 {
		checkpoint, err := FetchCheckpoint(ctx, client, shard.MonitoringURL)
		if err != nil {
			return fmt.Errorf("process shard checkpoint: %w", err)
		}
		if checkpoint.TreeSize == 0 {
			return fmt.Errorf("process shard checkpoint: tree size is zero")
		}
		treeSize = checkpoint.TreeSize
	}
	now := cfg.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	days := 200 * 24 * time.Hour
	if isLetsEncryptShard(shard) {
		days = 90 * 24 * time.Hour
	}
	var zoneFilter *zonefilter.Filter
	if strings.TrimSpace(cfg.ZonesFilter) != "" {
		zoneFilter, err = zonefilter.Load(cfg.ZonesFilter)
		if err != nil {
			return fmt.Errorf("process shard load zones filter: %w", err)
		}
	}
	candidatePath, err := streamCandidates(ctx, client, shard, treeSize, now.Add(-days), cfg, zoneFilter)
	if err != nil {
		return fmt.Errorf("process shard tiles: %w", err)
	}
	defer func() {
		if os.Getenv("KEEP_CANDIDATE_DEBUG") != "" {
			return
		}
		if removeErr := os.Remove(candidatePath); removeErr != nil && !errors.Is(removeErr, os.ErrNotExist) {
			retErr = errors.Join(retErr, fmt.Errorf("remove candidate stream: %w", removeErr))
		}
	}()
	if zoneFilter != nil {
		if strings.HasSuffix(strings.ToLower(outPath), ".parquet") && !cfg.DisableDuckDB {
			if err := writeCandidatesStreamToParquet(ctx, cfg, candidatePath, outPath); err != nil {
				return fmt.Errorf("process shard write filtered parquet %q: %w", outPath, err)
			}
			return nil
		}
		if err := writeCandidatesJSONL(ctx, outPath, candidatePath); err != nil {
			return fmt.Errorf("process shard write %q: %w", outPath, err)
		}
		return nil
	}
	if cfg.ZonesParquet == "" || cfg.DisableDuckDB {
		if err := writeCandidatesJSONL(ctx, outPath, candidatePath); err != nil {
			return fmt.Errorf("process shard write %q: %w", outPath, err)
		}
		return nil
	}
	if strings.HasSuffix(strings.ToLower(outPath), ".parquet") {
		if err := intersectCandidatesToParquet(ctx, cfg, candidatePath, outPath); err != nil {
			return fmt.Errorf("process shard zone intersection parquet: %w (candidate path %s)", err, candidatePath)
		}
		return nil
	}
	joinedPath, err := intersectCandidates(ctx, cfg, candidatePath)
	if err != nil {
		return fmt.Errorf("process shard zone intersection: %w (candidate path %s)", err, candidatePath)
	}
	defer func() {
		if removeErr := os.Remove(joinedPath); removeErr != nil && !errors.Is(removeErr, os.ErrNotExist) {
			retErr = errors.Join(retErr, fmt.Errorf("remove joined candidate stream: %w", removeErr))
		}
	}()
	if err := writeCandidatesCSV(ctx, outPath, joinedPath); err != nil {
		return fmt.Errorf("process shard write %q: %w", outPath, err)
	}
	return nil
}

func isLetsEncryptShard(shard Shard) bool {
	if shard.LetsEncrypt {
		return true
	}
	value := strings.ToLower(strings.Join([]string{shard.Name, shard.Provider, shard.LogURL, shard.MonitoringURL}, " "))
	normalized := strings.NewReplacer("'", "", " ", "", "-", "", "_", "").Replace(value)
	return strings.Contains(normalized, "letsencrypt")
}

type candidateRecord struct {
	Seq          uint64            `json:"seq"`
	Hostname     string            `json:"hostname"`
	EtldPlusOne  string            `json:"etld_plus_one"`
	PublicSuffix string            `json:"public_suffix"`
	Origin       string            `json:"origin"`
	CtEvidence   *model.CtEvidence `json:"ct_evidence,omitempty"`
}

type seenShard struct {
	mu    sync.Mutex
	hosts map[string]struct{}
}

type uncoveredShard struct {
	mu     sync.Mutex
	counts map[string]int
}

func fnvShardIdx(s string) uint64 {
	h := fnv.New64a()
	_, _ = h.Write([]byte(s))
	return h.Sum64() & 15
}

func streamCandidates(ctx context.Context, client *http.Client, shard Shard, treeSize uint64, cutoff time.Time, cfg Config, filter *zonefilter.Filter) (resultPath string, retErr error) {
	started := time.Now()
	candidateFile, err := os.CreateTemp(os.TempDir(), "gpt-share-scout-candidates-*.jsonl")
	if err != nil {
		return "", fmt.Errorf("create candidate stream: %w", err)
	}
	path := candidateFile.Name()
	removeOnError := true
	defer func() {
		if removeOnError {
			if removeErr := os.Remove(path); removeErr != nil && !errors.Is(removeErr, os.ErrNotExist) {
				retErr = errors.Join(retErr, fmt.Errorf("remove candidate stream: %w", removeErr))
			}
		}
	}()
	writer := bufio.NewWriterSize(candidateFile, 512*1024)
	now := cfg.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	logURL := firstNonEmpty(shard.LogURL, shard.MonitoringURL)
	var seq atomic.Uint64
	var totalSeen atomic.Uint64
	var keptCount atomic.Uint64
	var infraDropped atomic.Uint64
	var certPruned atomic.Uint64
	var tilesScanned atomic.Uint64
	var writeMu sync.Mutex

	const perShardLimit = maxInMemSeenHostnames / 16
	var seenShards [16]seenShard
	var uncoveredShards [16]uncoveredShard
	for i := range seenShards {
		seenShards[i].hosts = make(map[string]struct{}, 4096)
		uncoveredShards[i].counts = make(map[string]int, 256)
	}
	markSeen := func(hostname string) bool {
		sh := &seenShards[fnvShardIdx(hostname)]
		sh.mu.Lock()
		if _, ok := sh.hosts[hostname]; ok {
			sh.mu.Unlock()
			return true
		}
		if len(sh.hosts) < perShardLimit {
			sh.hosts[hostname] = struct{}{}
		}
		sh.mu.Unlock()
		return false
	}
	allowUncoveredApex := func(apex string) bool {
		sh := &uncoveredShards[fnvShardIdx(apex)]
		sh.mu.Lock()
		defer sh.mu.Unlock()
		if sh.counts[apex] >= 20 {
			return false
		}
		sh.counts[apex]++
		return true
	}

	flushBuf := func(buf *bytes.Buffer) error {
		if buf.Len() == 0 {
			return nil
		}
		writeMu.Lock()
		_, err := writer.Write(buf.Bytes())
		writeMu.Unlock()
		return err
	}

	processEntry := func(buf *bytes.Buffer, tile uint64, entry TileEntry) error {
		if entry.Precertificate || len(entry.CertificateDER) == 0 {
			return nil
		}
		cert, err := x509.ParseCertificate(entry.CertificateDER)
		if err != nil {
			return nil
		}
		if !cert.NotAfter.After(now) || hasPoisonExtension(cert) {
			return nil
		}
		if shouldPruneCertificate(cert) {
			certPruned.Add(1)
			return nil
		}
		globalEntryIdx := tile*tileWidth + entry.LocalIndex
		for _, hostname := range certificateNames(cert) {
			apex := registrableApex(hostname)
			if apex == "" {
				continue
			}
			if isCloudSuffix(hostname) || isCloudSuffix(apex) || isParkedDomain(hostname) || isParkedDomain(apex) {
				continue
			}
			if isInfraNoiseSubdomain(hostname, apex) || isDeepSubdomain(hostname) {
				infraDropped.Add(1)
				continue
			}
			totalSeen.Add(1)
			pubSuffix := extractTLD(apex)
			if filter != nil {
				if filter.IsCoveredTLD(pubSuffix) {
					if !filter.ContainsApex(apex) {
						continue
					}
				} else if !allowUncoveredApex(apex) {
					continue
				}
			}
			if markSeen(hostname) {
				continue
			}
			recSeq := seq.Add(1) - 1
			keptCount.Add(1)
			record := candidateRecord{
				Seq:          recSeq,
				Hostname:     hostname,
				EtldPlusOne:  apex,
				PublicSuffix: pubSuffix,
				Origin:       "ct",
				CtEvidence: &model.CtEvidence{
					LogURL:       logURL,
					EntryIndex:   globalEntryIdx,
					SCTTimestamp: entry.Timestamp,
					NotBefore:    cert.NotBefore,
					NotAfter:     cert.NotAfter,
				},
			}
			line, err := json.Marshal(record)
			if err != nil {
				return fmt.Errorf("marshal candidate %q: %w", hostname, err)
			}
			buf.Write(line)
			buf.WriteByte('\n')
		}
		return nil
	}

	if err := streamTiles(ctx, client, shard.MonitoringURL, treeSize, cutoff, cfg, func(tile uint64, body []byte) error {
		tilesScanned.Add(1)
		var tileBuf bytes.Buffer
		if err := parseTileReader(bytes.NewReader(body), func(entry TileEntry) error {
			return processEntry(&tileBuf, tile, entry)
		}); err != nil {
			return err
		}
		return flushBuf(&tileBuf)
	}); err != nil {
		if closeErr := candidateFile.Close(); closeErr != nil {
			return "", errors.Join(err, fmt.Errorf("close candidate stream: %w", closeErr))
		}
		return "", err
	}
	if err := writer.Flush(); err != nil {
		if closeErr := candidateFile.Close(); closeErr != nil {
			return "", errors.Join(fmt.Errorf("flush candidate stream: %w", err), fmt.Errorf("close candidate stream: %w", closeErr))
		}
		return "", fmt.Errorf("flush candidate stream: %w", err)
	}
	if err := candidateFile.Close(); err != nil {
		return "", fmt.Errorf("close candidate stream: %w", err)
	}
	removeOnError = false
	elapsed := time.Since(started)
	tiles := tilesScanned.Load()
	tps := float64(tiles) / mathMax(elapsed.Seconds(), 0.001)
	fmt.Fprintf(os.Stderr, "scan metrics [%s]: tiles=%d elapsed=%s rate=%.1f tiles/s candidates_seen=%d kept=%d infra_deep_pruned=%d cert_pruned=%d\n",
		shard.Name, tiles, elapsed.Round(time.Millisecond), tps, totalSeen.Load(), keptCount.Load(), infraDropped.Load(), certPruned.Load())
	return path, nil
}

func mathMax(a, b float64) float64 {
	if a > b {
		return a
	}
	return b
}

func streamTiles(ctx context.Context, client *http.Client, monitoringURL string, treeSize uint64, cutoff time.Time, cfg Config, handleTile func(uint64, []byte) error) error {
	lastTile := (treeSize - 1) / tileWidth
	var firstTile, endTile uint64
	if cfg.HasRange {
		firstTile = cfg.StartTile
		endTile = cfg.EndTile
		if endTile > lastTile {
			endTile = lastTile
		}
		if firstTile > endTile {
			return nil
		}
	} else {
		var found bool
		var err error
		firstTile, found, err = findFirstTile(ctx, client, monitoringURL, lastTile, lastTile, treeSize, cutoff)
		if err != nil {
			return err
		}
		if !found {
			return nil
		}
		endTile = lastTile
	}
	if cfg.MaxTiles > 0 {
		maxEnd := firstTile + uint64(cfg.MaxTiles) - 1
		if maxEnd < endTile {
			endTile = maxEnd
		}
	}
	workers := cfg.Concurrency
	if workers <= 0 {
		workers = defaultTileWorkers
	}
	total := endTile - firstTile + 1
	if uint64(workers) > total {
		workers = int(total)
	}
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	jobs := make(chan uint64, workers*2)
	var errMu sync.Mutex
	var firstErr error
	recordErr := func(err error) {
		if err == nil {
			return
		}
		errMu.Lock()
		if firstErr == nil {
			firstErr = err
			cancel()
		}
		errMu.Unlock()
	}

	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for tile := range jobs {
				if runCtx.Err() != nil {
					return
				}
				partial := tile == lastTile && treeSize%tileWidth != 0
				body, err := fetchTileBytes(runCtx, client, monitoringURL, tile, partial, treeSize)
				if err != nil {
					recordErr(err)
					return
				}
				if err := handleTile(tile, body); err != nil {
					recordErr(fmt.Errorf("parse tile %d: %w", tile, err))
					return
				}
			}
		}()
	}

	for tile := firstTile; tile <= endTile; tile++ {
		select {
		case jobs <- tile:
		case <-runCtx.Done():
			break
		}
		if runCtx.Err() != nil {
			break
		}
	}
	close(jobs)
	wg.Wait()
	return firstErr
}

func findFirstTile(ctx context.Context, client *http.Client, monitoringURL string, endTile, lastTile, treeSize uint64, cutoff time.Time) (uint64, bool, error) {
	if endTile == 0 && lastTile == 0 {
		entries, err := fetchTile(ctx, client, monitoringURL, 0, treeSize%tileWidth != 0, treeSize)
		if err != nil {
			return 0, false, err
		}
		return 0, tileHasTimestamp(entries, cutoff), nil
	}
	var low uint64
	high := endTile
	var first = endTile + 1
	for low <= high {
		mid := low + (high-low)/2
		entries, err := fetchTile(ctx, client, monitoringURL, mid, mid == lastTile && treeSize%tileWidth != 0, treeSize)
		if err != nil {
			return 0, false, err
		}
		if tileHasTimestamp(entries, cutoff) {
			first = mid
			if mid == 0 {
				break
			}
			high = mid - 1
		} else {
			low = mid + 1
		}
	}
	return first, first <= endTile, nil
}

func tileHasTimestamp(entries []TileEntry, cutoff time.Time) bool {
	for _, entry := range entries {
		if entry.Timestamp.IsZero() || !entry.Timestamp.Before(cutoff) {
			return true
		}
	}
	return false
}

func extractTLD(apex string) string {
	norm := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(apex)), ".")
	if norm == "" {
		return ""
	}
	suffix, _ := publicsuffix.PublicSuffix(norm)
	if suffix != "" {
		return strings.ToLower(suffix)
	}
	idx := strings.LastIndexByte(norm, '.')
	if idx < 0 || idx+1 >= len(norm) {
		return norm
	}
	return norm[idx+1:]
}

func shouldPruneCertificate(cert *x509.Certificate) bool {
	if cert == nil {
		return true
	}
	// Prune OV/EV organizational certificates and bulk shared-hosting certs (>10 SANs).
	if len(cert.Subject.Organization) > 0 {
		return true
	}
	if len(cert.DNSNames) > 10 {
		return true
	}
	return false
}

func isDeepSubdomain(hostname string) bool {
	// Prune 5+ label auto-generated deep subdomains (e.g. a1b2.prod.us-east-1.corp.com).
	return strings.Count(hostname, ".") >= 4
}

func isInfraNoiseSubdomain(hostname, apex string) bool {
	if hostname == apex || len(hostname) <= len(apex) {
		return false
	}
	dot := strings.IndexByte(hostname, '.')
	if dot <= 0 {
		return false
	}
	firstLabel := hostname[:dot]
	_, noise := infraNoiseLabels[firstLabel]
	return noise
}

func writeCandidatesStreamToParquet(ctx context.Context, cfg Config, candidatePath, outPath string) error {
	if err := os.MkdirAll(filepath.Dir(outPath), 0o755); err != nil && !errors.Is(err, os.ErrExist) {
		return fmt.Errorf("create parquet output directory: %w", err)
	}
	duckdb := cfg.DuckDBPath
	if duckdb == "" {
		duckdb = "duckdb"
	}
	info, err := os.Stat(candidatePath)
	if err != nil {
		return fmt.Errorf("stat candidate stream: %w", err)
	}
	commandCtx, cancel := context.WithTimeout(ctx, 15*time.Minute)
	defer cancel()
	var copySQL string
	if info.Size() == 0 {
		copySQL = "COPY (SELECT ''::VARCHAR AS hostname, ''::VARCHAR AS etld_plus_one, ''::VARCHAR AS origin, ''::VARCHAR AS log_url, 0::UBIGINT AS entry_index, TIMESTAMP '1970-01-01 00:00:00' AS sct_timestamp, TIMESTAMP '1970-01-01 00:00:00' AS not_before, TIMESTAMP '1970-01-01 00:00:00' AS not_after WHERE FALSE) TO '" + sqlQuote(outPath) + "' (FORMAT PARQUET, COMPRESSION ZSTD, ROW_GROUP_SIZE 500000);"
	} else {
		copySQL = "SET preserve_insertion_order=false; SET threads=2; SET memory_limit='7GB'; COPY (SELECT hostname, first(etld_plus_one) AS etld_plus_one, first(origin) AS origin, first(ct_evidence).log_url AS log_url, first(ct_evidence).entry_index AS entry_index, first(ct_evidence).sct_timestamp AS sct_timestamp, first(ct_evidence).not_before AS not_before, first(ct_evidence).not_after AS not_after FROM read_json_auto('" + sqlQuote(candidatePath) + "', format='newline_delimited', union_by_name=true) GROUP BY hostname ORDER BY hostname) TO '" + sqlQuote(outPath) + "' (FORMAT PARQUET, COMPRESSION ZSTD, ROW_GROUP_SIZE 500000);"
	}
	cmd := newDuckDBCommand(commandCtx, duckdb, "-c", copySQL)
	output, err := cmd.CombinedOutput()
	if err != nil {
		if len(output) > 0 {
			return fmt.Errorf("convert filtered candidates to parquet with duckdb: %w: %s", err, strings.TrimSpace(string(output)))
		}
		return fmt.Errorf("convert filtered candidates to parquet with duckdb: %w", err)
	}
	return nil
}

func intersectCandidatesToParquet(ctx context.Context, cfg Config, candidatePath, outPath string) error {
	if err := os.MkdirAll(filepath.Dir(outPath), 0o755); err != nil && !errors.Is(err, os.ErrExist) {
		return fmt.Errorf("create parquet output directory: %w", err)
	}
	duckdb := cfg.DuckDBPath
	if duckdb == "" {
		duckdb = "duckdb"
	}
	info, err := os.Stat(candidatePath)
	if err != nil {
		return fmt.Errorf("stat candidate stream: %w", err)
	}
	commandCtx, cancel := context.WithTimeout(ctx, 15*time.Minute)
	defer cancel()
	var copySQL string
	if info.Size() == 0 {
		copySQL = "COPY (SELECT ''::VARCHAR AS hostname, ''::VARCHAR AS etld_plus_one, ''::VARCHAR AS origin, ''::VARCHAR AS log_url, 0::UBIGINT AS entry_index, TIMESTAMP '1970-01-01 00:00:00' AS sct_timestamp, TIMESTAMP '1970-01-01 00:00:00' AS not_before, TIMESTAMP '1970-01-01 00:00:00' AS not_after WHERE FALSE) TO '" + sqlQuote(outPath) + "' (FORMAT PARQUET, COMPRESSION ZSTD, ROW_GROUP_SIZE 500000);"
	} else {
		template, err := sqlTemplates.ReadFile("sql/intersect_zones.sql")
		if err != nil {
			return fmt.Errorf("read embedded intersection SQL: %w", err)
		}
		sql := strings.ReplaceAll(string(template), "__CANDIDATE_PATH__", sqlQuote(candidatePath))
		sql = strings.ReplaceAll(sql, "__PARQUET_PATH__", sqlQuote(cfg.ZonesParquet))
		copySQL = "SET preserve_insertion_order=false; SET threads=2; SET memory_limit='7GB'; COPY (" + sql + ") TO '" + sqlQuote(outPath) + "' (FORMAT PARQUET, COMPRESSION ZSTD, ROW_GROUP_SIZE 500000);"
	}
	cmd := newDuckDBCommand(commandCtx, duckdb, "-c", copySQL)
	output, err := cmd.CombinedOutput()
	if err != nil {
		if len(output) > 0 {
			return fmt.Errorf("intersect candidate stream to parquet with duckdb: %w: %s", err, strings.TrimSpace(string(output)))
		}
		return fmt.Errorf("intersect candidate stream to parquet with duckdb: %w", err)
	}
	return nil
}

func intersectCandidates(ctx context.Context, cfg Config, candidatePath string) (string, error) {
	template, err := sqlTemplates.ReadFile("sql/intersect_zones.sql")
	if err != nil {
		return "", fmt.Errorf("read embedded intersection SQL: %w", err)
	}
	sql := strings.ReplaceAll(string(template), "__CANDIDATE_PATH__", sqlQuote(candidatePath))
	sql = strings.ReplaceAll(sql, "__PARQUET_PATH__", sqlQuote(cfg.ZonesParquet))
	joinedFile, err := os.CreateTemp(os.TempDir(), "gpt-share-scout-joined-*.csv")
	if err != nil {
		return "", fmt.Errorf("create joined candidate file: %w", err)
	}
	joinedPath := joinedFile.Name()
	if err := joinedFile.Close(); err != nil {
		removeErr := os.Remove(joinedPath)
		if removeErr != nil && !errors.Is(removeErr, os.ErrNotExist) {
			return "", errors.Join(fmt.Errorf("close joined candidate file: %w", err), fmt.Errorf("remove joined candidate file: %w", removeErr))
		}
		return "", fmt.Errorf("close joined candidate file: %w", err)
	}
	info, err := os.Stat(candidatePath)
	if err != nil {
		if removeErr := os.Remove(joinedPath); removeErr != nil && !errors.Is(removeErr, os.ErrNotExist) {
			return "", errors.Join(fmt.Errorf("stat candidate stream: %w", err), fmt.Errorf("remove joined candidate file: %w", removeErr))
		}
		return "", fmt.Errorf("stat candidate stream: %w", err)
	}
	if info.Size() == 0 {
		if err := os.WriteFile(joinedPath, []byte("hostname,origin,log_url,entry_index,not_before,not_after\n"), 0o600); err != nil {
			if removeErr := os.Remove(joinedPath); removeErr != nil && !errors.Is(removeErr, os.ErrNotExist) {
				return "", errors.Join(fmt.Errorf("write empty joined candidate header: %w", err), fmt.Errorf("remove joined candidate file: %w", removeErr))
			}
			return "", fmt.Errorf("write empty joined candidate header: %w", err)
		}
		return joinedPath, nil
	}
	duckdb := cfg.DuckDBPath
	if duckdb == "" {
		duckdb = "duckdb"
	}
	commandCtx, cancel := context.WithTimeout(ctx, 15*time.Minute)
	defer cancel()
	copySQL := "COPY (" + sql + ") TO '" + sqlQuote(joinedPath) + "' (FORMAT CSV, HEADER TRUE);"
	cmd := newDuckDBCommand(commandCtx, duckdb, "-c", copySQL)
	output, err := cmd.CombinedOutput()
	if err != nil {
		primary := fmt.Errorf("intersect candidate stream with duckdb: %w", err)
		if removeErr := os.Remove(joinedPath); removeErr != nil && !errors.Is(removeErr, os.ErrNotExist) {
			return "", errors.Join(primary, fmt.Errorf("remove joined candidate file: %w", removeErr))
		}
		if len(output) > 0 {
			return "", fmt.Errorf("intersect candidate stream with duckdb: %w: %s", err, strings.TrimSpace(string(output)))
		}
		return "", fmt.Errorf("intersect candidate stream with duckdb: %w", err)
	}
	return joinedPath, nil
}

// FetchCheckpoint retrieves and validates a static CT checkpoint.
func FetchCheckpoint(ctx context.Context, client *http.Client, monitoringURL string) (Checkpoint, error) {
	if ctx == nil {
		return Checkpoint{}, fmt.Errorf("fetch checkpoint: nil context")
	}
	if client == nil {
		return Checkpoint{}, fmt.Errorf("fetch checkpoint: nil HTTP client")
	}
	endpoint, err := joinURL(monitoringURL, "checkpoint")
	if err != nil {
		return Checkpoint{}, fmt.Errorf("fetch checkpoint URL: %w", err)
	}
	body, _, err := fetchBodyWithRetry(ctx, client, endpoint, "", false, 1<<20)
	if err != nil {
		return Checkpoint{}, fmt.Errorf("get checkpoint: %w", err)
	}
	checkpoint, err := parseCheckpoint(body)
	if err != nil {
		return Checkpoint{}, fmt.Errorf("parse checkpoint: %w", err)
	}
	return checkpoint, nil
}

func parseCheckpoint(body []byte) (Checkpoint, error) {
	text := strings.TrimSpace(string(body))
	if text == "" {
		return Checkpoint{}, fmt.Errorf("empty checkpoint")
	}
	var treeSize uint64
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) >= 2 && strings.EqualFold(fields[0], "tree_size") {
			value, err := parseUint(fields[1])
			if err != nil {
				return Checkpoint{}, fmt.Errorf("invalid tree size %q: %w", fields[1], err)
			}
			treeSize = value
			continue
		}
		if treeSize == 0 && len(fields) >= 1 && isDecimal(fields[0]) {
			value, err := parseUint(fields[0])
			if err == nil {
				treeSize = value
			}
		}
	}
	if treeSize == 0 {
		return Checkpoint{}, fmt.Errorf("tree size missing")
	}
	return Checkpoint{TreeSize: treeSize, Raw: text}, nil
}

func parseUint(value string) (uint64, error) {
	var n uint64
	for _, r := range value {
		if r < '0' || r > '9' {
			return 0, fmt.Errorf("%q is not decimal", value)
		}
		n = n*10 + uint64(r-'0')
	}
	return n, nil
}

func isDecimal(value string) bool {
	return value != "" && strings.Trim(value, "0123456789") == ""
}

func fetchTile(ctx context.Context, client *http.Client, monitoringURL string, tile uint64, partial bool, treeSize uint64) ([]TileEntry, error) {
	body, err := fetchTileBytes(ctx, client, monitoringURL, tile, partial, treeSize)
	if err != nil {
		return nil, err
	}
	entries, err := parseTile(body)
	if err != nil {
		return nil, fmt.Errorf("parse tile %d: %w", tile, err)
	}
	return entries, nil
}

const staticCTUserAgent = "gpt-share-scout/1.0 (+https://github.com/lianyu19664/gpt-share-scout)"

func retryDelay(resp *http.Response, attempt int) time.Duration {
	if resp != nil {
		if raw := strings.TrimSpace(resp.Header.Get("Retry-After")); raw != "" {
			if secs, err := strconv.Atoi(raw); err == nil && secs > 0 {
				if secs > 30 {
					secs = 30
				}
				return time.Duration(secs) * time.Second
			}
		}
	}
	delay := time.Duration(1<<attempt) * time.Second
	if delay > 30*time.Second {
		delay = 30 * time.Second
	}
	return delay
}

func isRetryableStatus(code int) bool {
	return code == http.StatusTooManyRequests ||
		code == http.StatusRequestTimeout ||
		code == http.StatusInternalServerError ||
		code == http.StatusBadGateway ||
		code == http.StatusServiceUnavailable ||
		code == http.StatusGatewayTimeout
}

func isRetryableErr(ctx context.Context, err error) bool {
	if err == nil || ctx.Err() != nil {
		return false
	}
	if errors.Is(err, context.Canceled) {
		return false
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return true
	}
	var netErr net.Error
	if errors.As(err, &netErr) {
		return true
	}
	msg := strings.ToLower(err.Error())
	for _, needle := range []string{
		"timeout",
		"connection reset",
		"broken pipe",
		"eof",
		"tls handshake",
		"temporary",
		"http2:",
		"force closed",
		"goaway",
		"use of closed network connection",
		"stream error",
	} {
		if strings.Contains(msg, needle) {
			return true
		}
	}
	return false
}

func sleepWithContext(ctx context.Context, delay time.Duration) error {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func fetchBodyWithRetry(ctx context.Context, client *http.Client, endpoint, fallbackEndpoint string, noCache bool, maxBytes int64) ([]byte, string, error) {
	const maxAttempts = 5
	currentEndpoint := endpoint
	currentNoCache := noCache
	fallbackUsed := false
	var lastErr error

	for attempt := 0; attempt < maxAttempts; attempt++ {
		attemptCtx, cancel := context.WithTimeout(ctx, defaultTimeout)
		req, err := http.NewRequestWithContext(attemptCtx, http.MethodGet, currentEndpoint, nil)
		if err != nil {
			cancel()
			return nil, "", fmt.Errorf("create request: %w", err)
		}
		req.Header.Set("User-Agent", staticCTUserAgent)
		if currentNoCache {
			req.Header.Set("Cache-Control", "no-cache")
			req.Header.Set("Pragma", "no-cache")
		}
		resp, err := client.Do(req)
		if err != nil {
			cancel()
			lastErr = err
			if !isRetryableErr(ctx, err) || attempt == maxAttempts-1 {
				return nil, "", err
			}
			if sleepErr := sleepWithContext(ctx, retryDelay(nil, attempt)); sleepErr != nil {
				return nil, "", sleepErr
			}
			continue
		}

		// A partial tile (.p/<width>) may be promoted to a full tile while a
		// long-running scan is in progress; C2SP logs may then return 404 for
		// the superseded partial path. Fall back to the full tile path.
		if resp.StatusCode == http.StatusNotFound && fallbackEndpoint != "" && !fallbackUsed {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
			_ = resp.Body.Close()
			cancel()
			currentEndpoint = fallbackEndpoint
			currentNoCache = false
			fallbackUsed = true
			attempt--
			continue
		}

		if isRetryableStatus(resp.StatusCode) {
			delay := retryDelay(resp, attempt)
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
			_ = resp.Body.Close()
			cancel()
			lastErr = fmt.Errorf("unexpected HTTP status %s", resp.Status)
			if attempt == maxAttempts-1 {
				return nil, "", lastErr
			}
			if sleepErr := sleepWithContext(ctx, delay); sleepErr != nil {
				return nil, "", sleepErr
			}
			continue
		}

		if resp.StatusCode != http.StatusOK {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
			_ = resp.Body.Close()
			cancel()
			return nil, "", fmt.Errorf("unexpected HTTP status %s", resp.Status)
		}

		contentType := resp.Header.Get("Content-Type")
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
		closeErr := resp.Body.Close()
		cancel()
		if readErr == nil && int64(len(body)) > maxBytes {
			return nil, "", fmt.Errorf("response body exceeds limit of %d bytes", maxBytes)
		}
		if readErr != nil {
			lastErr = readErr
			if !isRetryableErr(ctx, readErr) || attempt == maxAttempts-1 {
				return nil, "", readErr
			}
			if sleepErr := sleepWithContext(ctx, retryDelay(nil, attempt)); sleepErr != nil {
				return nil, "", sleepErr
			}
			continue
		}
		if closeErr != nil {
			return nil, "", fmt.Errorf("close response body: %w", closeErr)
		}
		return body, contentType, nil
	}
	if lastErr != nil {
		return nil, "", lastErr
	}
	return nil, "", fmt.Errorf("exhausted retries for %s", currentEndpoint)
}

func fetchTileBytes(ctx context.Context, client *http.Client, monitoringURL string, tile uint64, partial bool, treeSize uint64) ([]byte, error) {
	fullPath := staticTilePath(tile, false, tileWidth)
	reqPath := fullPath
	var fallbackEndpoint string
	if partial {
		width := treeSize % tileWidth
		if width == 0 {
			width = tileWidth
		}
		reqPath = staticTilePath(tile, true, width)
		var err error
		fallbackEndpoint, err = joinURL(monitoringURL, fullPath)
		if err != nil {
			return nil, fmt.Errorf("tile %d fallback URL: %w", tile, err)
		}
	}
	endpoint, err := joinURL(monitoringURL, reqPath)
	if err != nil {
		return nil, fmt.Errorf("tile %d URL: %w", tile, err)
	}
	body, contentType, err := fetchBodyWithRetry(ctx, client, endpoint, fallbackEndpoint, partial, maxTileResponseBytes)
	if err != nil {
		return nil, fmt.Errorf("get tile %d: %w", tile, err)
	}
	if !strings.HasPrefix(strings.ToLower(contentType), "application/octet-stream") {
		return nil, fmt.Errorf("tile %d: invalid Content-Type %q", tile, contentType)
	}
	return body, nil
}

func staticTilePath(index uint64, partial bool, width uint64) string {
	value := fmt.Sprintf("%d", index)
	if remainder := len(value) % 3; remainder != 0 {
		value = strings.Repeat("0", 3-remainder) + value
	}
	segments := make([]string, 0, len(value)/3)
	for offset := 0; offset < len(value); offset += 3 {
		segment := value[offset : offset+3]
		if offset+3 < len(value) {
			segment = "x" + segment
		}
		segments = append(segments, segment)
	}
	path := "tile/data/" + strings.Join(segments, "/")
	if partial {
		path += fmt.Sprintf(".p/%d", width)
	}
	return path
}

func parseTile(body []byte) ([]TileEntry, error) {
	var entries []TileEntry
	err := parseTileReader(bytes.NewReader(body), func(entry TileEntry) error {
		entries = append(entries, entry)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return entries, nil
}

func parseTileReader(reader io.Reader, callback func(TileEntry) error) error {
	var timestampBytes [8]byte
	var entryTypeBytes [2]byte
	var localIdx uint64
	for {
		read, err := io.ReadFull(reader, timestampBytes[:])
		if err == io.EOF && read == 0 {
			return nil
		}
		if err != nil {
			return fmt.Errorf("read tile timestamp: %w", err)
		}
		if _, err := io.ReadFull(reader, entryTypeBytes[:]); err != nil {
			return fmt.Errorf("read tile entry type: %w", err)
		}
		timestamp := time.UnixMilli(int64(binary.BigEndian.Uint64(timestampBytes[:]))).UTC()
		entryType := binary.BigEndian.Uint16(entryTypeBytes[:])
		entry := TileEntry{LocalIndex: localIdx, Timestamp: timestamp}
		localIdx++
		switch entryType {
		case 0:
			certificate, err := readThreeByteBytes(reader, "certificate")
			if err != nil {
				return err
			}
			entry.CertificateDER = certificate
		case 1:
			if err := discardN(reader, 32, "issuer key hash"); err != nil {
				return err
			}
			if _, err := readThreeByteBytes(reader, "tbs certificate"); err != nil {
				return err
			}
			entry.Precertificate = true
		default:
			return fmt.Errorf("unsupported tile entry type %d", entryType)
		}
		if _, err := readTwoByteBytes(reader, "CT extensions"); err != nil {
			return err
		}
		if entryType == 1 {
			if _, err := readThreeByteBytes(reader, "precertificate"); err != nil {
				return err
			}
		}
		chain, err := readTwoByteBytes(reader, "chain fingerprints")
		if err != nil {
			return err
		}
		if len(chain)%32 != 0 {
			return fmt.Errorf("chain fingerprints length %d is not a multiple of 32", len(chain))
		}
		if err := callback(entry); err != nil {
			return fmt.Errorf("process tile entry: %w", err)
		}
	}
}

func readThreeByteBytes(reader io.Reader, label string) ([]byte, error) {
	var lengthBytes [3]byte
	if _, err := io.ReadFull(reader, lengthBytes[:]); err != nil {
		return nil, fmt.Errorf("read %s length: %w", label, err)
	}
	length := int(lengthBytes[0])<<16 | int(lengthBytes[1])<<8 | int(lengthBytes[2])
	if length > 64<<20 {
		return nil, fmt.Errorf("%s length %d exceeds limit", label, length)
	}
	value := make([]byte, length)
	if _, err := io.ReadFull(reader, value); err != nil {
		return nil, fmt.Errorf("read %s: %w", label, err)
	}
	return value, nil
}

func readTwoByteBytes(reader io.Reader, label string) ([]byte, error) {
	var lengthBytes [2]byte
	if _, err := io.ReadFull(reader, lengthBytes[:]); err != nil {
		return nil, fmt.Errorf("read %s length: %w", label, err)
	}
	length := int(binary.BigEndian.Uint16(lengthBytes[:]))
	if length > 64<<20 {
		return nil, fmt.Errorf("%s length %d exceeds limit", label, length)
	}
	value := make([]byte, length)
	if _, err := io.ReadFull(reader, value); err != nil {
		return nil, fmt.Errorf("read %s: %w", label, err)
	}
	return value, nil
}

func discardN(reader io.Reader, count int, label string) error {
	if _, err := io.CopyN(io.Discard, reader, int64(count)); err != nil {
		return fmt.Errorf("read %s: %w", label, err)
	}
	return nil
}

func certificateNames(cert *x509.Certificate) []string {
	seen := make(map[string]struct{})
	var names []string
	for _, value := range append(append([]string(nil), cert.DNSNames...), cert.Subject.CommonName) {
		name := strings.ToLower(strings.TrimSpace(value))
		name = strings.TrimSuffix(name, ".")
		name = strings.TrimPrefix(name, "*.")
		if name == "" || strings.Contains(name, "xn--") || !isASCII(name) || strings.ContainsAny(name, " /\\") {
			continue
		}
		if _, ok := seen[name]; ok {
			continue
		}
		seen[name] = struct{}{}
		names = append(names, name)
	}
	return names
}

func isASCII(value string) bool {
	for _, r := range value {
		if r > 127 {
			return false
		}
	}
	return true
}

func hasPoisonExtension(cert *x509.Certificate) bool {
	for _, extension := range cert.Extensions {
		if extension.Id.String() == poisonOID {
			return true
		}
	}
	return false
}

func registrableApex(hostname string) string {
	name := strings.TrimSuffix(strings.ToLower(hostname), ".")
	apex, err := publicsuffix.EffectiveTLDPlusOne(name)
	if err != nil {
		return ""
	}
	return apex
}

func isParkedDomain(value string) bool {
	value = strings.ToLower(strings.TrimSuffix(value, "."))
	for _, suffix := range parkedSuffixes {
		if value == suffix || strings.HasSuffix(value, "."+suffix) {
			return true
		}
	}
	return false
}

func isCloudSuffix(value string) bool {
	value = strings.ToLower(strings.TrimSuffix(value, "."))
	for _, suffix := range cloudSuffixes {
		if value == suffix || strings.HasSuffix(value, "."+suffix) {
			return true
		}
	}
	return false
}

func newDuckDBCommand(ctx context.Context, path string, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, path, args...)
	env := make([]string, 0, len(os.Environ()))
	for _, value := range os.Environ() {
		if strings.HasPrefix(value, "CODEX_") {
			continue
		}
		env = append(env, value)
	}
	cmd.Env = env
	return cmd
}

func sqlQuote(value string) string {
	return strings.ReplaceAll(value, "'", "''")
}

func parseDuckTime(value string) (time.Time, error) {
	for _, layout := range []string{time.RFC3339Nano, "2006-01-02 15:04:05Z07", "2006-01-02 15:04:05-07", "2006-01-02 15:04:05"} {
		if parsed, err := time.Parse(layout, value); err == nil {
			return parsed, nil
		}
	}
	return time.Time{}, fmt.Errorf("unsupported timestamp %q", value)
}

func writeCandidatesJSONL(ctx context.Context, outPath, candidatePath string) (retErr error) {
	if err := os.MkdirAll(filepath.Dir(outPath), 0o755); err != nil && !errors.Is(err, os.ErrExist) {
		return fmt.Errorf("create candidate output directory: %w", err)
	}
	input, err := os.Open(candidatePath)
	if err != nil {
		return fmt.Errorf("open candidate stream: %w", err)
	}
	defer func() {
		if closeErr := input.Close(); closeErr != nil {
			retErr = errors.Join(retErr, fmt.Errorf("close candidate input: %w", closeErr))
		}
	}()
	writer, err := model.NewJSONLZstdWriter(ctx, outPath)
	if err != nil {
		return err
	}
	decoder := json.NewDecoder(input)
	for {
		var row candidateRecord
		err := decoder.Decode(&row)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			closeErr := writer.Close()
			if closeErr != nil {
				return fmt.Errorf("decode candidate stream: %w; close output: %v", err, closeErr)
			}
			return fmt.Errorf("decode candidate stream: %w", err)
		}
		candidate := model.Candidate{Hostname: row.Hostname, Origin: row.Origin, CtEvidence: row.CtEvidence}
		if err := writer.Write(ctx, candidate); err != nil {
			closeErr := writer.Close()
			if closeErr != nil {
				return fmt.Errorf("write candidate: %w; close output: %v", err, closeErr)
			}
			return err
		}
	}
	if err := writer.Close(); err != nil {
		return fmt.Errorf("close candidate output: %w", err)
	}
	return nil
}

func writeCandidatesCSV(ctx context.Context, outPath, joinedPath string) (retErr error) {
	if err := os.MkdirAll(filepath.Dir(outPath), 0o755); err != nil && !errors.Is(err, os.ErrExist) {
		return fmt.Errorf("create candidate output directory: %w", err)
	}
	input, err := os.Open(joinedPath)
	if err != nil {
		return fmt.Errorf("open joined candidate stream: %w", err)
	}
	defer func() {
		if closeErr := input.Close(); closeErr != nil {
			retErr = errors.Join(retErr, fmt.Errorf("close candidate input: %w", closeErr))
		}
	}()
	reader := csv.NewReader(input)
	header, err := reader.Read()
	if err != nil {
		return fmt.Errorf("read joined candidate header: %w", err)
	}
	columns := make(map[string]int, len(header))
	for index, name := range header {
		columns[strings.ToLower(strings.TrimSpace(name))] = index
	}
	for _, name := range []string{"hostname", "origin", "log_url", "entry_index", "not_before", "not_after"} {
		if _, ok := columns[name]; !ok {
			return fmt.Errorf("joined candidate output missing %q column", name)
		}
	}
	writer, err := model.NewJSONLZstdWriter(ctx, outPath)
	if err != nil {
		return err
	}
	for {
		record, err := reader.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			closeErr := writer.Close()
			if closeErr != nil {
				return fmt.Errorf("read joined candidate row: %w; close output: %v", err, closeErr)
			}
			return fmt.Errorf("read joined candidate row: %w", err)
		}
		entryIndex, err := strconv.ParseUint(record[columns["entry_index"]], 10, 64)
		if err != nil {
			closeErr := writer.Close()
			if closeErr != nil {
				return fmt.Errorf("parse joined candidate entry index: %w; close output: %v", err, closeErr)
			}
			return fmt.Errorf("parse joined candidate entry index: %w", err)
		}
		notBefore, err := parseDuckTime(record[columns["not_before"]])
		if err != nil {
			closeErr := writer.Close()
			if closeErr != nil {
				return fmt.Errorf("write candidate: %w; close output: %v", err, closeErr)
			}
			return err
		}
		notAfter, err := parseDuckTime(record[columns["not_after"]])
		if err != nil {
			closeErr := writer.Close()
			if closeErr != nil {
				return fmt.Errorf("write candidate: %w; close output: %v", err, closeErr)
			}
			return err
		}
		candidate := model.Candidate{Hostname: record[columns["hostname"]], Origin: record[columns["origin"]], CtEvidence: &model.CtEvidence{LogURL: record[columns["log_url"]], EntryIndex: entryIndex, NotBefore: notBefore, NotAfter: notAfter}}
		if err := writer.Write(ctx, candidate); err != nil {
			closeErr := writer.Close()
			if closeErr != nil {
				return fmt.Errorf("write candidate: %w; close output: %v", err, closeErr)
			}
			return err
		}
	}
	if err := writer.Close(); err != nil {
		return fmt.Errorf("close candidate output: %w", err)
	}
	return nil
}

func explicitClient(client *http.Client, timeout time.Duration) (*http.Client, error) {
	if client != nil {
		return client, nil
	}
	if timeout <= 0 {
		timeout = defaultTimeout
	}
	transport := &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		DialContext:           (&net.Dialer{Timeout: timeout, KeepAlive: 30 * time.Second}).DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          128,
		MaxIdleConnsPerHost:   64,
		MaxConnsPerHost:       64,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   timeout,
		ResponseHeaderTimeout: timeout,
		ExpectContinueTimeout: 2 * time.Second,
	}
	return &http.Client{Transport: transport, Timeout: 2 * timeout}, nil
}

func joinURL(base, suffix string) (string, error) {
	parsed, err := url.Parse(base)
	if err != nil {
		return "", fmt.Errorf("parse base URL: %w", err)
	}
	if parsed.Scheme == "" || parsed.Host == "" {
		return "", fmt.Errorf("base URL lacks scheme or host")
	}
	parsed.Path = strings.TrimRight(parsed.Path, "/") + "/" + strings.TrimLeft(suffix, "/")
	parsed.RawQuery = ""
	return parsed.String(), nil
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if value != "" {
			return value
		}
	}
	return ""
}
