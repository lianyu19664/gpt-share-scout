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
	"time"

	"golang.org/x/net/publicsuffix"
	"gpt-share-scout/internal/model"
)

//go:embed sql/join.sql sql/intersect_zones.sql
var sqlTemplates embed.FS

const (
	defaultTimeout = 30 * time.Second
	tileWidth      = 256
	poisonOID      = "1.3.6.1.4.1.11129.2.4.3"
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

// Config controls shard processing. A zero value uses production defaults.
type Config struct {
	HTTPClient        *http.Client
	DuckDBPath        string
	ZonesParquet      string
	Now               time.Time
	Concurrency       int
	RequestTimeout    time.Duration
	MaxCertificates   int
	MaxTiles          int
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

// Checkpoint is a parsed static CT checkpoint.
type Checkpoint struct {
	TreeSize uint64
	RootHash []byte
	Raw      string
}

// TileEntry is a decoded C2SP static CT TileLeaf entry. Data is either a final
// leaf certificate or a precertificate entry.
type TileEntry struct {
	CertificateDER []byte
	Precertificate bool
	Timestamp      time.Time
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
	checkpoint, err := FetchCheckpoint(ctx, client, shard.MonitoringURL)
	if err != nil {
		return fmt.Errorf("process shard checkpoint: %w", err)
	}
	if checkpoint.TreeSize == 0 {
		return fmt.Errorf("process shard checkpoint: tree size is zero")
	}
	now := cfg.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	days := 200 * 24 * time.Hour
	if isLetsEncryptShard(shard) {
		days = 90 * 24 * time.Hour
	}
	candidatePath, err := streamCandidates(ctx, client, shard, checkpoint.TreeSize, now.Add(-days), cfg)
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
	if cfg.ZonesParquet == "" || cfg.DisableDuckDB {
		if err := writeCandidatesJSONL(ctx, outPath, candidatePath); err != nil {
			return fmt.Errorf("process shard write %q: %w", outPath, err)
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
	Seq         uint64            `json:"seq"`
	Hostname    string            `json:"hostname"`
	EtldPlusOne string            `json:"etld_plus_one"`
	Origin      string            `json:"origin"`
	CtEvidence  *model.CtEvidence `json:"ct_evidence,omitempty"`
}

func streamCandidates(ctx context.Context, client *http.Client, shard Shard, treeSize uint64, cutoff time.Time, cfg Config) (resultPath string, retErr error) {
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
	writer := bufio.NewWriterSize(candidateFile, 256*1024)
	var sequence uint64
	writeEntry := func(entry TileEntry) error {
		if entry.Precertificate || len(entry.CertificateDER) == 0 {
			return nil
		}
		cert, err := x509.ParseCertificate(entry.CertificateDER)
		if err != nil {
			return nil
		}
		now := cfg.Now
		if now.IsZero() {
			now = time.Now().UTC()
		}
		if !cert.NotAfter.After(now) || hasPoisonExtension(cert) {
			return nil
		}
		for _, hostname := range certificateNames(cert) {
			apex := registrableApex(hostname)
			if apex == "" {
				continue
			}
			if isCloudSuffix(hostname) || isCloudSuffix(apex) || isParkedDomain(hostname) || isParkedDomain(apex) {
				continue
			}
			record := candidateRecord{
				Seq: sequence, Hostname: hostname, EtldPlusOne: apex, Origin: "ct",
				CtEvidence: &model.CtEvidence{LogURL: firstNonEmpty(shard.LogURL, shard.MonitoringURL), EntryIndex: sequence, NotBefore: cert.NotBefore, NotAfter: cert.NotAfter},
			}
			sequence++
			line, err := json.Marshal(record)
			if err != nil {
				return fmt.Errorf("marshal candidate %q: %w", hostname, err)
			}
			if _, err := writer.Write(append(line, '\n')); err != nil {
				return fmt.Errorf("write candidate %q: %w", hostname, err)
			}
		}
		return nil
	}
	if err := streamTiles(ctx, client, shard.MonitoringURL, treeSize, cutoff, cfg, writeEntry); err != nil {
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
	return path, nil
}

func streamTiles(ctx context.Context, client *http.Client, monitoringURL string, treeSize uint64, cutoff time.Time, cfg Config, callback func(TileEntry) error) error {
	lastTile := (treeSize - 1) / tileWidth
	firstTile, found, err := findFirstTile(ctx, client, monitoringURL, lastTile, lastTile, treeSize, cutoff)
	if err != nil {
		return err
	}
	if !found {
		return nil
	}
	endTile := lastTile
	if cfg.MaxTiles > 0 {
		maxEnd := firstTile + uint64(cfg.MaxTiles) - 1
		if maxEnd < endTile {
			endTile = maxEnd
		}
	}
	workers := cfg.Concurrency
	if workers <= 0 {
		workers = 16
	}
	total := endTile - firstTile + 1
	if uint64(workers) > total {
		workers = int(total)
	}
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	jobs := make(chan uint64, workers*2)
	var cbMu sync.Mutex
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
	safeCallback := func(entry TileEntry) error {
		cbMu.Lock()
		defer cbMu.Unlock()
		return callback(entry)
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
				if err := fetchTileStream(runCtx, client, monitoringURL, tile, partial, treeSize, safeCallback); err != nil {
					recordErr(err)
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
	commandCtx, cancel := context.WithTimeout(ctx, 5*time.Minute)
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
func FetchCheckpoint(ctx context.Context, client *http.Client, monitoringURL string) (checkpoint Checkpoint, retErr error) {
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
	requestCtx, cancel := context.WithTimeout(ctx, defaultTimeout)
	defer cancel()
	resp, err := doGETWithRetry(requestCtx, client, endpoint, false)
	if err != nil {
		return Checkpoint{}, fmt.Errorf("get checkpoint: %w", err)
	}
	if resp == nil || resp.Body == nil {
		return Checkpoint{}, fmt.Errorf("get checkpoint: empty response")
	}
	defer func() {
		if closeErr := resp.Body.Close(); closeErr != nil && retErr == nil {
			retErr = fmt.Errorf("close checkpoint response body: %w", closeErr)
		}
	}()
	if resp.StatusCode != http.StatusOK {
		return Checkpoint{}, fmt.Errorf("get checkpoint: unexpected HTTP status %s", resp.Status)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return Checkpoint{}, fmt.Errorf("read checkpoint: %w", err)
	}
	checkpoint, err = parseCheckpoint(body)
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
	var entries []TileEntry
	err := fetchTileStream(ctx, client, monitoringURL, tile, partial, treeSize, func(entry TileEntry) error {
		entries = append(entries, entry)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return entries, nil
}

const staticCTUserAgent = "gpt-share-scout/1.0 (+https://github.com/lianyu19664/gpt-share-scout)"

func retryDelay(resp *http.Response, attempt int) time.Duration {
	if raw := strings.TrimSpace(resp.Header.Get("Retry-After")); raw != "" {
		if secs, err := strconv.Atoi(raw); err == nil && secs > 0 {
			if secs > 30 {
				secs = 30
			}
			return time.Duration(secs) * time.Second
		}
	}
	return time.Duration(1<<attempt) * time.Second
}

func isRetryableStatus(code int) bool {
	return code == http.StatusTooManyRequests ||
		code == http.StatusBadGateway ||
		code == http.StatusServiceUnavailable ||
		code == http.StatusGatewayTimeout
}

func doGETWithRetry(ctx context.Context, client *http.Client, endpoint string, noCache bool) (*http.Response, error) {
	const maxAttempts = 5
	for attempt := 0; attempt < maxAttempts; attempt++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
		if err != nil {
			return nil, fmt.Errorf("create request: %w", err)
		}
		req.Header.Set("User-Agent", staticCTUserAgent)
		if noCache {
			req.Header.Set("Cache-Control", "no-cache")
			req.Header.Set("Pragma", "no-cache")
		}
		resp, err := client.Do(req)
		if err != nil {
			return nil, err
		}
		if !isRetryableStatus(resp.StatusCode) || attempt == maxAttempts-1 {
			return resp, nil
		}
		delay := retryDelay(resp, attempt)
		if closeErr := resp.Body.Close(); closeErr != nil {
			return nil, fmt.Errorf("close retryable response body: %w", closeErr)
		}
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, ctx.Err()
		case <-timer.C:
		}
	}
	return nil, fmt.Errorf("exhausted retries for %s", endpoint)
}

func fetchTileStream(ctx context.Context, client *http.Client, monitoringURL string, tile uint64, partial bool, treeSize uint64, callback func(TileEntry) error) (retErr error) {
	reqPath := staticTilePath(tile, false, tileWidth)
	if partial {
		width := treeSize % tileWidth
		if width == 0 {
			width = tileWidth
		}
		reqPath = staticTilePath(tile, true, width)
	}
	endpoint, err := joinURL(monitoringURL, reqPath)
	if err != nil {
		return fmt.Errorf("tile %d URL: %w", tile, err)
	}
	requestCtx, cancel := context.WithTimeout(ctx, defaultTimeout)
	defer cancel()
	resp, err := doGETWithRetry(requestCtx, client, endpoint, partial)
	if err != nil {
		return fmt.Errorf("get tile %d: %w", tile, err)
	}
	if resp == nil || resp.Body == nil {
		return fmt.Errorf("get tile %d: empty response", tile)
	}
	defer func() {
		if closeErr := resp.Body.Close(); closeErr != nil && retErr == nil {
			retErr = fmt.Errorf("close tile %d response body: %w", tile, closeErr)
		}
	}()
	contentType := strings.ToLower(resp.Header.Get("Content-Type"))
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("tile %d: unexpected HTTP status %s", tile, resp.Status)
	}
	if !strings.HasPrefix(contentType, "application/octet-stream") {
		return fmt.Errorf("tile %d: invalid Content-Type %q", tile, resp.Header.Get("Content-Type"))
	}
	if err := parseTileReader(resp.Body, callback); err != nil {
		return fmt.Errorf("parse tile %d: %w", tile, err)
	}
	return nil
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
		entry := TileEntry{Timestamp: timestamp}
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
		DialContext:           (&net.Dialer{Timeout: timeout}).DialContext,
		TLSHandshakeTimeout:   timeout,
		ResponseHeaderTimeout: timeout,
		ExpectContinueTimeout: timeout,
	}
	return &http.Client{Transport: transport, Timeout: timeout}, nil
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
