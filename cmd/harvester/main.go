package main

import (
	"context"
	"embed"
	"encoding/csv"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"gpt-share-scout/internal/ct"
	"gpt-share-scout/internal/dns"
	"gpt-share-scout/internal/model"
	"gpt-share-scout/internal/zones"
)

//go:embed sql/finalize.sql sql/finalize_parquet.sql
var sqlTemplates embed.FS

const (
	defaultTilesPerShard = 250000
	defaultDedupBuckets  = 16
	maxMatrixShards      = 240
)

func main() {
	ctx := context.Background()
	if err := run(ctx, os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: harvester <prepare-zones|scan-shard|finalize> [flags]")
	}
	switch args[0] {
	case "prepare-zones":
		return runPrepareZones(ctx, args[1:])
	case "scan-shard":
		return runScanShard(ctx, args[1:])
	case "finalize":
		return runFinalize(ctx, args[1:])
	case "help", "--help", "-h":
		return fmt.Errorf("usage: harvester <prepare-zones|scan-shard|finalize> [flags]")
	default:
		return fmt.Errorf("unknown subcommand %q", args[0])
	}
}

func runPrepareZones(ctx context.Context, args []string) error {
	flags := flag.NewFlagSet("prepare-zones", flag.ContinueOnError)
	flags.SetOutput(os.Stderr)
	runID := flags.String("run-id", "", "harvest run identifier")
	outParquet := flags.String("out-parquet", "zones.parquet", "output zones parquet path")
	outFilter := flags.String("out-filter", "", "optional output path for Binary Fuse16 zone filter (.bff)")
	githubOutput := flags.String("github-output", "", "GitHub Actions output file")
	czdsTokenFile := flags.String("czds-token-file", "", "CZDS token file")
	czdsBaseURL := flags.String("czds-base-url", "https://czds-api.icann.org", "CZDS API base URL")
	zoneURLs := flags.String("zone-urls", "", "comma-separated zone URLs")
	rootZoneURL := flags.String("root-zone-url", "", "IANA root zone URL")
	pslURL := flags.String("psl-url", "", "Public Suffix List URL")
	logListURL := flags.String("log-list-url", zones.DefaultLogListURL, "Chrome CT log list URL")
	maxZones := flags.Int("max-zones", 0, "maximum zones to stream, or zero for unlimited")
	maxLines := flags.Int("max-lines-per-zone", 0, "maximum lines per zone, or zero for unlimited")
	tilesPerShard := flags.Uint64("tiles-per-shard", defaultTilesPerShard, "maximum CT tiles per matrix sub-shard, or zero to disable splitting")
	maxTiles := flags.Int("max-tiles", 0, "maximum CT tiles per log when planning sub-shards, or zero for unlimited")
	stateIn := flags.String("state-in", "", "optional prior CT watermark state JSON path for incremental scans")
	stateOut := flags.String("state-out", "", "optional output path for the next CT watermark state JSON")
	fullRescan := flags.Bool("full-rescan", false, "ignore prior watermark state and scan full lookback window")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return fmt.Errorf("parse prepare-zones flags: %w", err)
	}
	if *maxZones < 0 || *maxLines < 0 || *maxTiles < 0 {
		return fmt.Errorf("prepare-zones bounds must be non-negative")
	}
	var prevState ct.WatermarkState
	if !*fullRescan && strings.TrimSpace(*stateIn) != "" {
		var err error
		prevState, err = ct.LoadWatermarkState(*stateIn)
		if err != nil {
			return fmt.Errorf("load watermark state: %w", err)
		}
	}
	configuredZones := splitComma(*zoneURLs)
	rootURL, psl := *rootZoneURL, *pslURL
	result, err := zones.Prepare(ctx, zones.Config{
		CZDSBaseURL:     *czdsBaseURL,
		CZDSTokenFile:   *czdsTokenFile,
		ZoneURLs:        configuredZones,
		RootZoneURL:     rootURL,
		PSLURL:          psl,
		MaxZones:        *maxZones,
		MaxLinesPerZone: *maxLines,
		OutParquet:      *outParquet,
		OutFilter:       *outFilter,
		LogListURL:      *logListURL,
	})
	if err != nil {
		return fmt.Errorf("prepare zones: %w", err)
	}
	if len(result.Shards) > 0 && *tilesPerShard > 0 {
		planned, nextState := expandShardMatrix(ctx, result.Shards, *tilesPerShard, *maxTiles, prevState)
		matrixJSON, err := json.Marshal(planned)
		if err != nil {
			return fmt.Errorf("encode planned shard matrix: %w", err)
		}
		result.MatrixJSON = matrixJSON
		if strings.TrimSpace(*stateOut) != "" {
			if err := ct.SaveWatermarkState(*stateOut, nextState); err != nil {
				return fmt.Errorf("save next watermark state: %w", err)
			}
		}
	}
	if *runID != "" {
		if err := writeMatrixFile(result.MatrixJSON, *runID); err != nil {
			return err
		}
	}
	if *githubOutput != "" {
		if err := writeGitHubOutputs(*githubOutput, result); err != nil {
			return err
		}
	}
	return nil
}

func expandShardMatrix(ctx context.Context, shards []zones.Shard, tilesPerShard uint64, maxTiles int, prevState ct.WatermarkState) ([]ct.PlannedShard, ct.WatermarkState) {
	type shardBounds struct {
		shard     ct.Shard
		treeSize  uint64
		startTile uint64
		endTile   uint64
		planned   bool
	}
	now := time.Now().UTC()
	nextState := ct.WatermarkState{
		Version:   1,
		UpdatedAt: now,
		Logs:      make(map[string]ct.LogWatermark, len(shards)),
	}
	for k, v := range prevState.Logs {
		nextState.Logs[k] = v
	}

	bounds := make([]shardBounds, 0, len(shards))
	for _, s := range shards {
		ctShard := ct.Shard{
			Name:          s.Name,
			LogURL:        s.LogURL,
			MonitoringURL: s.MonitoringURL,
			Provider:      s.Provider,
			LetsEncrypt:   isLetsEncryptShard(s.Name, s.MonitoringURL),
		}
		planCfg := ct.Config{MaxTiles: maxTiles}
		normURL := strings.TrimRight(strings.TrimSpace(s.MonitoringURL), "/")
		if prev, ok := prevState.Logs[normURL]; ok && prev.TreeSize > 0 {
			planCfg.HasMinStart = true
			planCfg.MinStartTile = ct.NextStartTile(prev)
		}
		parts, err := ct.PlanShardRanges(ctx, planCfg, ctShard, 0)
		if err != nil {
			fmt.Fprintf(os.Stderr, "warning: plan ranges for shard %q failed (%v); falling back to single shard\n", s.Name, err)
			bounds = append(bounds, shardBounds{shard: ctShard})
			continue
		}
		if len(parts) == 0 {
			continue
		}
		p := parts[0]
		// If bounded by maxTiles, advance watermark conservatively to endTile's full tile boundary.
		wmTreeSize := p.TreeSize
		if maxTiles > 0 {
			candidateSize := (p.EndTile + 1) * 256
			if candidateSize < wmTreeSize {
				wmTreeSize = candidateSize
			}
		}
		nextState.Logs[normURL] = ct.LogWatermark{
			MonitoringURL: normURL,
			TreeSize:      wmTreeSize,
			LastTile:      p.EndTile,
			UpdatedAt:     now,
		}
		bounds = append(bounds, shardBounds{
			shard:     ctShard,
			treeSize:  p.TreeSize,
			startTile: p.StartTile,
			endTile:   p.EndTile,
			planned:   true,
		})
	}
	step := tilesPerShard
	for {
		planned := make([]ct.PlannedShard, 0, len(bounds))
		for _, b := range bounds {
			if !b.planned {
				planned = append(planned, ct.PlannedShard{
					Name:          b.shard.Name,
					LogURL:        b.shard.LogURL,
					MonitoringURL: b.shard.MonitoringURL,
					Provider:      b.shard.Provider,
				})
				continue
			}
			planned = append(planned, ct.SplitTileRange(b.shard, b.treeSize, b.startTile, b.endTile, step)...)
		}
		if len(planned) <= maxMatrixShards || step == 0 {
			return planned, nextState
		}
		step *= 2
	}
}

func runScanShard(ctx context.Context, args []string) error {
	flags := flag.NewFlagSet("scan-shard", flag.ContinueOnError)
	flags.SetOutput(os.Stderr)
	flags.String("run-id", "", "harvest run identifier")
	shardName := flags.String("shard-name", "shard", "CT shard name")
	logURL := flags.String("log-url", "", "CT monitoring URL")
	zonesParquet := flags.String("zones-parquet", "zones.parquet", "zones parquet path")
	zonesFilter := flags.String("zones-filter", "", "optional Binary Fuse16 zone filter (.bff) for in-memory pruning")
	maxTiles := flags.Int("max-tiles", 0, "maximum CT data tiles to fetch, or zero for unlimited")
	tileConcurrency := flags.Int("tile-concurrency", 24, "concurrent CT tile workers per shard")
	startTile := flags.Uint64("start-tile", 0, "inclusive start CT tile index for sub-shard range")
	endTile := flags.Uint64("end-tile", 0, "inclusive end CT tile index for sub-shard range")
	treeSize := flags.Uint64("tree-size", 0, "pinned CT checkpoint tree size for sub-shard range")
	out := flags.String("out", "", "output path (.parquet or .jsonl.zst)")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return fmt.Errorf("parse scan-shard flags: %w", err)
	}
	if *logURL == "" {
		return fmt.Errorf("scan-shard requires --log-url")
	}
	if *maxTiles < 0 {
		return fmt.Errorf("scan-shard --max-tiles must be non-negative")
	}
	if *out == "" {
		*out = "shard_" + safeName(*shardName) + ".parquet"
	}
	hasRange := *treeSize > 0
	if hasRange && *startTile > *endTile {
		return fmt.Errorf("scan-shard --start-tile (%d) exceeds --end-tile (%d)", *startTile, *endTile)
	}
	if err := ct.ProcessShard(ctx, ct.Config{
		ZonesParquet: *zonesParquet,
		ZonesFilter:  *zonesFilter,
		MaxTiles:     *maxTiles,
		Concurrency:  *tileConcurrency,
		StartTile:    *startTile,
		EndTile:      *endTile,
		TreeSize:     *treeSize,
		HasRange:     hasRange,
	}, ct.Shard{
		Name:          *shardName,
		MonitoringURL: *logURL,
		LetsEncrypt:   isLetsEncryptShard(*shardName, *logURL),
	}, *out); err != nil {
		return fmt.Errorf("scan shard %q: %w", *shardName, err)
	}
	return nil
}

func isLetsEncryptShard(name, logURL string) bool {
	value := strings.ToLower(name + " " + logURL)
	normalized := strings.NewReplacer("'", "", " ", "", "-", "", "_", "").Replace(value)
	return strings.Contains(normalized, "letsencrypt")
}

func runFinalize(ctx context.Context, args []string) (retErr error) {
	flags := flag.NewFlagSet("finalize", flag.ContinueOnError)
	flags.SetOutput(os.Stderr)
	runID := flags.String("run-id", "", "harvest run identifier")
	shardsDir := flags.String("shards-dir", ".", "directory containing shard_*.parquet or shard_*.jsonl.zst")
	out := flags.String("out", "", "final JSONL Zstandard path")
	dnsServers := flags.String("dns-servers", "", "comma-separated DNS servers")
	dnsConcurrency := flags.Int("dns-concurrency", 1024, "maximum concurrent DNS probes")
	skipAAAA := flags.Bool("skip-aaaa", true, "skip AAAA fallback queries when A record has no public address")
	dedupBuckets := flags.Int("dedup-buckets", defaultDedupBuckets, "hash buckets for memory-bounded DuckDB deduplication")
	bucketStart := flags.Int("bucket-start", 0, "inclusive starting hash bucket index for parallel finalize")
	bucketEnd := flags.Int("bucket-end", -1, "inclusive ending hash bucket index (-1 = last bucket)")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return fmt.Errorf("parse finalize flags: %w", err)
	}
	if *out == "" {
		if *runID == "" {
			return fmt.Errorf("finalize requires --out or --run-id")
		}
		*out = "harvest_" + safeName(*runID) + ".jsonl.zst"
	}
	if *dnsConcurrency < 1 {
		return fmt.Errorf("finalize --dns-concurrency must be positive")
	}
	if *dedupBuckets < 1 {
		*dedupBuckets = 1
	}
	parquetPaths, err := filepath.Glob(filepath.Join(*shardsDir, "shard_*.parquet"))
	if err != nil {
		return fmt.Errorf("find parquet shard outputs: %w", err)
	}
	jsonlPaths, err := filepath.Glob(filepath.Join(*shardsDir, "shard_*.jsonl.zst"))
	if err != nil {
		return fmt.Errorf("find jsonl shard outputs: %w", err)
	}
	useParquet := len(parquetPaths) > 0
	config := dns.DefaultConfig()
	if *dnsServers != "" {
		config.Servers = splitComma(*dnsServers)
	}
	config.Concurrency = *dnsConcurrency
	config.SkipAAAA = *skipAAAA
	prober, err := dns.NewProber(config)
	if err != nil {
		return fmt.Errorf("create DNS prober: %w", err)
	}
	writer, err := model.NewJSONLZstdWriter(ctx, *out)
	if err != nil {
		return fmt.Errorf("open final output: %w", err)
	}
	if !useParquet && len(jsonlPaths) == 0 {
		if err := writer.Close(); err != nil {
			return fmt.Errorf("close empty final output: %w", err)
		}
		return nil
	}
	if !useParquet {
		hasCandidates, err := shardsHaveCandidates(ctx, *shardsDir)
		if err != nil {
			closeErr := writer.Close()
			return fmt.Errorf("inspect shard candidates: %w", errors.Join(err, closeErr))
		}
		if !hasCandidates {
			if err := writer.Close(); err != nil {
				return fmt.Errorf("close empty final output: %w", err)
			}
			return nil
		}
	}
	startBucket := *bucketStart
	endBucket := *bucketEnd
	if endBucket < 0 || endBucket >= *dedupBuckets {
		endBucket = *dedupBuckets - 1
	}
	if startBucket < 0 {
		startBucket = 0
	}
	finStart := time.Now()
	var totalUnique uint64
	for bucket := startBucket; bucket <= endBucket; bucket++ {
		bStart := time.Now()
		joinedPath, err := deduplicateCandidatesBucket(ctx, *shardsDir, useParquet, bucket, *dedupBuckets)
		if err != nil {
			closeErr := writer.Close()
			return fmt.Errorf("deduplicate candidates (bucket %d/%d): %w", bucket+1, *dedupBuckets, errors.Join(err, closeErr))
		}
		dedupDur := time.Since(bStart)
		pStart := time.Now()
		bucketUnique, streamErr := streamFinalizeCandidates(ctx, prober, writer, joinedPath, *dnsConcurrency)
		totalUnique += bucketUnique
		removeErr := os.Remove(joinedPath)
		if removeErr != nil && !errors.Is(removeErr, os.ErrNotExist) {
			retErr = errors.Join(retErr, fmt.Errorf("remove temporary deduplicated candidates: %w", removeErr))
		}
		if streamErr != nil {
			closeErr := writer.Close()
			return fmt.Errorf("finalize candidates (bucket %d/%d): %w", bucket+1, *dedupBuckets, errors.Join(streamErr, closeErr))
		}
		fmt.Fprintf(os.Stderr, "finalize bucket %d/%d: unique=%d dedup=%s probe=%s\n",
			bucket+1, *dedupBuckets, bucketUnique, dedupDur.Round(time.Millisecond), time.Since(pStart).Round(time.Millisecond))
	}
	stats := prober.Stats()
	elapsed := time.Since(finStart)
	qps := float64(stats.Total) / elapsed.Seconds()
	livePct := 0.0
	if stats.Total > 0 {
		livePct = float64(stats.Live) * 100.0 / float64(stats.Total)
	}
	fmt.Fprintf(os.Stderr, "finalize metrics [buckets %d..%d/%d]: unique=%d probed=%d live=%d (%.2f%%) nxdomain=%d retries=%d elapsed=%s qps=%.1f\n",
		startBucket, endBucket, *dedupBuckets, totalUnique, stats.Total, stats.Live, livePct, stats.NXDomain, stats.Retries, elapsed.Round(time.Millisecond), qps)
	if err := writer.Close(); err != nil {
		return fmt.Errorf("close final output: %w", err)
	}
	return retErr
}

func inspectParquetColumns(ctx context.Context, glob string) map[string]bool {
	cols := make(map[string]bool)
	qCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	sql := "SELECT column_name FROM (DESCRIBE SELECT * FROM read_parquet('" + sqlQuote(glob) + "', union_by_name=true) LIMIT 0);"
	cmd := newDuckDBCommand(qCtx, "duckdb", "-csv", "-noheader", "-c", sql)
	out, err := cmd.Output()
	if err != nil {
		return cols
	}
	for _, line := range strings.Split(string(out), "\n") {
		name := strings.ToLower(strings.Trim(strings.TrimSpace(line), `"`))
		if name != "" {
			cols[name] = true
		}
	}
	return cols
}

func deduplicateCandidatesBucket(ctx context.Context, shardsDir string, useParquet bool, bucket, buckets int) (string, error) {
	var sql string
	if useParquet {
		glob := filepath.Join(shardsDir, "shard_*.parquet")
		cols := inspectParquetColumns(ctx, glob)
		sctExpr := "'' AS sct_timestamp"
		if cols["sct_timestamp"] {
			sctExpr = "first(sct_timestamp) AS sct_timestamp"
		}
		hashKey := "hostname"
		if cols["etld_plus_one"] {
			hashKey = "COALESCE(NULLIF(etld_plus_one, ''), hostname)"
		}
		bucketFilter := ""
		if buckets > 1 {
			bucketFilter = fmt.Sprintf("WHERE (hash(%s) %% %d) = %d", hashKey, buckets, bucket)
		}
		sql = fmt.Sprintf(`SELECT
  hostname,
  first(origin) AS origin,
  first(log_url) AS log_url,
  first(entry_index) AS entry_index,
  %s,
  first(not_before) AS not_before,
  first(not_after) AS not_after
FROM read_parquet('%s', union_by_name=true)
%s
GROUP BY hostname`, sctExpr, sqlQuote(glob), bucketFilter)
	} else {
		template, err := sqlTemplates.ReadFile("sql/finalize.sql")
		if err != nil {
			return "", fmt.Errorf("read embedded finalize SQL: %w", err)
		}
		glob := filepath.Join(shardsDir, "shard_*.jsonl.zst")
		bucketFilter := ""
		if buckets > 1 {
			bucketFilter = fmt.Sprintf("WHERE (hash(hostname) %% %d) = %d", buckets, bucket)
		}
		sql = strings.ReplaceAll(string(template), "__SHARDS_GLOB__", sqlQuote(glob))
		sql = strings.ReplaceAll(sql, "__BUCKET_FILTER__", bucketFilter)
		sql = strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(sql), ";"))
	}
	joinedFile, err := os.CreateTemp(os.TempDir(), fmt.Sprintf("gpt-share-scout-finalize-b%02d-*.csv", bucket))
	if err != nil {
		return "", fmt.Errorf("create temporary deduplicated candidates: %w", err)
	}
	joinedPath := joinedFile.Name()
	if err := joinedFile.Close(); err != nil {
		removeErr := os.Remove(joinedPath)
		return "", errors.Join(fmt.Errorf("close temporary deduplicated candidates: %w", err), removeErr)
	}
	commandCtx, cancel := context.WithTimeout(ctx, 45*time.Minute)
	defer cancel()
	copySQL := "SET preserve_insertion_order=false; SET threads=2; SET memory_limit='7GB'; COPY (" + sql + ") TO '" + sqlQuote(joinedPath) + "' (FORMAT CSV, HEADER TRUE);"
	cmd := newDuckDBCommand(commandCtx, "duckdb", "-c", copySQL)
	output, err := cmd.CombinedOutput()
	if err != nil {
		removeErr := os.Remove(joinedPath)
		return "", errors.Join(fmt.Errorf("deduplicate shard candidates with duckdb: %w: %s", err, strings.TrimSpace(string(output))), removeErr)
	}
	return joinedPath, nil
}

func shardsHaveCandidates(ctx context.Context, shardsDir string) (bool, error) {
	paths, err := filepath.Glob(filepath.Join(shardsDir, "shard_*.jsonl.zst"))
	if err != nil {
		return false, fmt.Errorf("find shard outputs: %w", err)
	}
	for _, path := range paths {
		reader, err := model.NewJSONLZstdReader(ctx, path)
		if err != nil {
			return false, fmt.Errorf("open shard %q: %w", path, err)
		}
		var candidate model.Candidate
		hasCandidate, nextErr := reader.Next(ctx, &candidate)
		closeErr := reader.Close()
		if nextErr != nil || closeErr != nil {
			return false, errors.Join(fmt.Errorf("read shard %q: %w", path, nextErr), closeErr)
		}
		if hasCandidate {
			return true, nil
		}
	}
	return false, nil
}

func streamFinalizeCandidates(ctx context.Context, prober *dns.Prober, writer *model.JSONLZstdWriter, path string, concurrency int) (uniqueCount uint64, retErr error) {
	file, err := os.Open(path)
	if err != nil {
		return 0, fmt.Errorf("open deduplicated candidates: %w", err)
	}
	defer func() {
		if closeErr := file.Close(); closeErr != nil {
			retErr = errors.Join(retErr, fmt.Errorf("close deduplicated candidate file: %w", closeErr))
		}
	}()
	reader := csv.NewReader(file)
	header, err := reader.Read()
	if err != nil {
		return 0, fmt.Errorf("read deduplicated candidate header: %w", err)
	}
	columns := make(map[string]int, len(header))
	for index, name := range header {
		columns[strings.ToLower(strings.TrimSpace(name))] = index
	}
	for _, name := range []string{"hostname", "origin", "log_url", "entry_index", "not_before", "not_after"} {
		if _, ok := columns[name]; !ok {
			return 0, fmt.Errorf("deduplicated candidate output missing %q", name)
		}
	}
	sctCol, hasSCT := columns["sct_timestamp"]
	if concurrency < 1 {
		concurrency = 1024
	}

	pipeCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	jobs := make(chan model.Candidate, concurrency*4)
	live := make(chan model.Candidate, concurrency*2)

	var writeErr error
	var writeDone sync.WaitGroup
	writeDone.Add(1)
	go func() {
		defer writeDone.Done()
		for cand := range live {
			if err := writer.Write(pipeCtx, cand); err != nil {
				writeErr = fmt.Errorf("write live candidate %q: %w", cand.Hostname, err)
				cancel()
				return
			}
		}
	}()

	var workerWG sync.WaitGroup
	workerWG.Add(concurrency)
	for i := 0; i < concurrency; i++ {
		go func() {
			defer workerWG.Done()
			for cand := range jobs {
				if pipeCtx.Err() != nil {
					return
				}
				res, _ := prober.Probe(pipeCtx, cand.Hostname)
				if len(res.Addresses) == 0 {
					continue
				}
				select {
				case live <- cand:
				case <-pipeCtx.Done():
					return
				}
			}
		}()
	}

	var readErr error
	for {
		row, err := reader.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			readErr = fmt.Errorf("read deduplicated candidate: %w", err)
			break
		}
		if len(row) != len(header) {
			readErr = fmt.Errorf("deduplicated candidate row has %d columns, want %d", len(row), len(header))
			break
		}
		entryIndex, err := strconv.ParseUint(row[columns["entry_index"]], 10, 64)
		if err != nil {
			readErr = fmt.Errorf("parse candidate entry index: %w", err)
			break
		}
		notBefore, err := parseDuckTime(row[columns["not_before"]])
		if err != nil {
			readErr = fmt.Errorf("parse candidate not_before: %w", err)
			break
		}
		notAfter, err := parseDuckTime(row[columns["not_after"]])
		if err != nil {
			readErr = fmt.Errorf("parse candidate not_after: %w", err)
			break
		}
		var sctTime time.Time
		if hasSCT && strings.TrimSpace(row[sctCol]) != "" {
			if parsed, parseErr := parseDuckTime(row[sctCol]); parseErr == nil {
				sctTime = parsed
			}
		}
		cand := model.Candidate{
			Hostname: row[columns["hostname"]],
			Origin:   row[columns["origin"]],
			CtEvidence: &model.CtEvidence{
				LogURL:       row[columns["log_url"]],
				EntryIndex:   entryIndex,
				SCTTimestamp: sctTime,
				NotBefore:    notBefore,
				NotAfter:     notAfter,
			},
		}
		uniqueCount++
		select {
		case jobs <- cand:
		case <-pipeCtx.Done():
			break
		}
		if pipeCtx.Err() != nil {
			break
		}
	}

	close(jobs)
	workerWG.Wait()
	close(live)
	writeDone.Wait()

	if readErr != nil {
		return uniqueCount, readErr
	}
	if writeErr != nil {
		return uniqueCount, writeErr
	}
	if err := ctx.Err(); err != nil {
		return uniqueCount, err
	}
	return uniqueCount, nil
}

func parseDuckTime(value string) (time.Time, error) {
	for _, layout := range []string{time.RFC3339Nano, "2006-01-02 15:04:05Z07:00", "2006-01-02 15:04:05Z07", "2006-01-02 15:04:05-07", "2006-01-02 15:04:05"} {
		if parsed, err := time.Parse(layout, value); err == nil {
			return parsed, nil
		}
	}
	return time.Time{}, fmt.Errorf("unsupported timestamp %q", value)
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

func writeGitHubOutputs(path string, result zones.Result) error {
	matrix := result.MatrixJSON
	if len(matrix) == 0 {
		matrix = []byte("[]")
	}
	if !json.Valid(matrix) {
		return fmt.Errorf("encode GitHub shard matrix: invalid JSON")
	}
	contents := "shards=" + string(matrix) + "\n"
	covered, err := json.Marshal(result.CoveredTLDs)
	if err != nil {
		return fmt.Errorf("encode covered TLDs: %w", err)
	}
	contents += "covered_tlds=" + string(covered) + "\n"
	if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
		return fmt.Errorf("write GitHub outputs %q: %w", path, err)
	}
	return nil
}

func writeMatrixFile(matrix []byte, runID string) error {
	if len(matrix) == 0 {
		matrix = []byte("[]")
	}
	path := "shards_matrix_" + safeName(runID) + ".json"
	if err := os.WriteFile(path, matrix, 0o600); err != nil {
		return fmt.Errorf("write shard matrix %q: %w", path, err)
	}
	return nil
}

func splitComma(value string) []string {
	parts := strings.Split(value, ",")
	result := make([]string, 0, len(parts))
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part != "" {
			result = append(result, part)
		}
	}
	return result
}

func safeName(value string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return "shard"
	}
	var builder strings.Builder
	for _, r := range value {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.' {
			builder.WriteRune(r)
		}
	}
	if builder.Len() == 0 {
		return "shard"
	}
	return builder.String()
}
