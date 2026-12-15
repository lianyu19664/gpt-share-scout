// Command prober runs Stage 4 edge HTTPS probing against a Stage 3 harvest
// package (harvest_<run_id>.jsonl.zst), exports classified targets, or launches
// the embedded localhost Web UI dashboard.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"gpt-share-scout/internal/cluster"
	"gpt-share-scout/internal/evaluate"
	"gpt-share-scout/internal/model"
	"gpt-share-scout/internal/probe"
	"gpt-share-scout/internal/store"
	"gpt-share-scout/internal/ui"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := run(ctx, os.Args[1:]); err != nil {
		fmt.Fprintf(os.Stderr, "%v\n", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return usageError()
	}
	switch args[0] {
	case "run":
		return runProbeCLI(ctx, args[1:])
	case "export":
		return runExport(ctx, args[1:])
	case "ui":
		return runUI(ctx, args[1:])
	case "filter":
		return runFilter(ctx, args[1:])
	case "cluster":
		return runCluster(ctx, args[1:])
	case "help", "--help", "-h":
		fmt.Println("usage: prober <run|export|ui|filter|cluster> [flags]")
		return nil
	default:
		return fmt.Errorf("unknown subcommand %q\n%w", args[0], usageError())
	}
}

func usageError() error {
	return errors.New("usage: prober <run|export|ui|filter|cluster> [flags]")
}

func runUI(ctx context.Context, args []string) error {
	flags := flag.NewFlagSet("ui", flag.ContinueOnError)
	addr := flags.String("addr", "127.0.0.1:0", "loopback listen address (e.g. 127.0.0.1:8787 or 127.0.0.1:0)")
	dbPath := flags.String("db", "prober.db", "default SQLite database path")
	noBrowser := flags.Bool("no-browser", false, "do not auto-open the system browser")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	srv := ui.NewServer(executeProbe, *dbPath)
	return srv.Serve(ctx, *addr, !*noBrowser)
}

func runProbeCLI(ctx context.Context, args []string) error {
	flags := flag.NewFlagSet("run", flag.ContinueOnError)
	inputPath := flags.String("input", "", "input harvest file, directory, or glob pattern (.jsonl.zst / .jsonl.zst.enc)")
	decryptKey := flags.String("decrypt-key", "", "AES-256-CBC passphrase for .enc harvest input (defaults to ARTIFACT_KEY env)")
	dbPath := flags.String("db", "prober.db", "SQLite database path")
	concurrency := flags.Int("concurrency", 256, "maximum concurrent probes")
	dnsServers := flags.String("dns-servers", "", "comma-separated upstream DNS servers (host:port)")
	resume := flags.Bool("resume", true, "skip hostnames already completed in SQLite")
	skipWAFStore := flags.Bool("skip-waf-store", false, "do not persist WAF verdict rows into results table")
	maxHosts := flags.Int("max-hosts", 0, "maximum candidates to process (0 = unlimited)")
	shardIndex := flags.Int("shard-index", 0, "0-based sub-shard index for distributed probing")
	shardTotal := flags.Int("shard-total", 1, "total sub-shards for distributed probing")
	exportOut := flags.String("export-out", "", "optional path to auto-export non-Unknown JSONL hits after run")
	keywordFilter := flags.String("keyword-filter", "", "optional hostname keyword whitelist (empty=full scan, \"ai\"=built-in AI whitelist, or comma-separated terms)")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	cfg := ui.RunConfig{
		Input:         *inputPath,
		DecryptKey:    *decryptKey,
		DB:            *dbPath,
		Concurrency:   *concurrency,
		DNSServers:    *dnsServers,
		Resume:        *resume,
		SkipWAFStore:  *skipWAFStore,
		MaxHosts:      *maxHosts,
		ShardIndex:    *shardIndex,
		ShardTotal:    *shardTotal,
		ExportOut:     *exportOut,
		KeywordFilter: *keywordFilter,
	}
	return executeProbe(ctx, cfg, nil)
}

func executeProbe(ctx context.Context, cfg ui.RunConfig, tracker *ui.Tracker) (retErr error) {
	if strings.TrimSpace(cfg.Input) == "" {
		return errors.New("prober run: --input is required")
	}
	if strings.TrimSpace(cfg.DB) == "" {
		cfg.DB = "prober.db"
	}

	st, err := store.Open(ctx, filepath.Clean(cfg.DB))
	if err != nil {
		return err
	}
	defer func() {
		if closeErr := st.Close(); closeErr != nil && retErr == nil {
			retErr = closeErr
		}
	}()

	pCfg := probe.DefaultConfig()
	if cfg.Concurrency > 0 {
		pCfg.GlobalConcurrency = cfg.Concurrency
	}
	if strings.TrimSpace(cfg.DNSServers) != "" {
		for _, part := range strings.Split(cfg.DNSServers, ",") {
			if trimmed := strings.TrimSpace(part); trimmed != "" {
				pCfg.DNSServers = append(pCfg.DNSServers, trimmed)
			}
		}
	}
	client, err := probe.NewClient(pCfg)
	if err != nil {
		return err
	}
	defer client.Close()

	inputFiles, err := resolveHarvestInputs(cfg.Input)
	if err != nil {
		return fmt.Errorf("resolve harvest input: %w", err)
	}

	type workItem struct {
		hostname string
		origin   string
		attempt  int
	}
	jobs := make(chan workItem, pCfg.GlobalConcurrency*2)
	saveCh := make(chan evaluate.Result, pCfg.GlobalConcurrency*2)
	retryCh := make(chan store.RetryRequest, pCfg.GlobalConcurrency*2)
	var saveWG sync.WaitGroup
	var retryWG sync.WaitGroup
	var wg sync.WaitGroup
	var errMu sync.Mutex
	var firstErr error
	var permDNSSkipped atomic.Int64
	skipProgress := !cfg.Resume
	recordErr := func(e error) {
		if e == nil || errors.Is(e, context.Canceled) {
			return
		}
		errMu.Lock()
		if firstErr == nil {
			firstErr = e
		}
		errMu.Unlock()
	}

	enqueueRetry := func(req store.RetryRequest) {
		if req.Attempt < store.MaxRetryAttempts && tracker != nil {
			tracker.RecordRetryError(req.Cause)
		}
		retryCh <- req
	}

	worker := func() {
		defer wg.Done()
		for item := range jobs {
			if ctx.Err() != nil {
				return
			}
			if client.IsWildcardSuppressed(item.hostname) {
				continue
			}
			if tracker != nil {
				tracker.WorkerEnter()
			}
			sess, err := client.NewSession(ctx, item.hostname, item.origin)
			if err != nil {
				if tracker != nil {
					tracker.WorkerLeave()
				}
				if probe.IsPermanentSessionError(err) {
					permDNSSkipped.Add(1)
					continue
				}
				if skipProgress {
					continue
				}
				enqueueRetry(store.RetryRequest{
					Hostname: item.hostname,
					Origin:   item.origin,
					Attempt:  item.attempt,
					Cause:    err,
				})
				continue
			}
			originIP := sess.NonCDNOriginIP()
			res, evalErr := evaluate.Evaluate(ctx, sess, item.hostname, item.origin)
			sess.Close()
			if tracker != nil {
				tracker.WorkerLeave()
			}

			if evalErr != nil {
				var tErr *evaluate.TransientError
				if errors.As(evalErr, &tErr) {
					if !skipProgress || tErr.Kind == evaluate.KindRateLimited {
						enqueueRetry(store.RetryRequest{
							Hostname:   item.hostname,
							Origin:     item.origin,
							Attempt:    item.attempt,
							RetryAfter: tErr.RetryAfter,
							Cause:      tErr,
						})
					}
					continue
				}
				recordErr(evalErr)
				continue
			}
			if res.Verdict == evaluate.VerdictUnknown {
				client.RecordNonTargetHost(item.hostname, originIP)
			} else {
				client.ResetWildcardCounter(item.hostname, originIP)
			}
			saveCh <- res
		}
	}

	saveWG.Add(1)
	go func() {
		defer saveWG.Done()
		const maxBatch = 100
		batch := make([]evaluate.Result, 0, maxBatch)
		ticker := time.NewTicker(250 * time.Millisecond)
		defer ticker.Stop()
		flushBatch := func() {
			if len(batch) == 0 {
				return
			}
			writeCtx := ctx
			var cancel context.CancelFunc
			if writeCtx.Err() != nil {
				writeCtx, cancel = context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			}
			if saveErr := st.SaveResultsBatchOpts(writeCtx, batch, cfg.SkipWAFStore, skipProgress); saveErr != nil {
				recordErr(saveErr)
			} else if tracker != nil {
				for _, r := range batch {
					tracker.RecordResult(r)
				}
			}
			if cancel != nil {
				cancel()
			}
			batch = batch[:0]
		}
		for {
			select {
			case r, ok := <-saveCh:
				if !ok {
					flushBatch()
					return
				}
				batch = append(batch, r)
				if len(batch) >= maxBatch {
					flushBatch()
				}
			case <-ticker.C:
				flushBatch()
			}
		}
	}()

	retryWG.Add(1)
	go func() {
		defer retryWG.Done()
		const maxBatch = 100
		batch := make([]store.RetryRequest, 0, maxBatch)
		ticker := time.NewTicker(250 * time.Millisecond)
		defer ticker.Stop()
		flushRetries := func() {
			if len(batch) == 0 {
				return
			}
			writeCtx := ctx
			var cancel context.CancelFunc
			if writeCtx.Err() != nil {
				writeCtx, cancel = context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			}
			if schedErr := st.ScheduleRetriesBatch(writeCtx, batch); schedErr != nil {
				recordErr(schedErr)
			}
			if cancel != nil {
				cancel()
			}
			batch = batch[:0]
		}
		for {
			select {
			case req, ok := <-retryCh:
				if !ok {
					flushRetries()
					return
				}
				batch = append(batch, req)
				if len(batch) >= maxBatch {
					flushRetries()
				}
			case <-ticker.C:
				flushRetries()
			}
		}
	}()

	for i := 0; i < pCfg.GlobalConcurrency; i++ {
		wg.Add(1)
		go worker()
	}

	shutdownWorkers := func() {
		close(jobs)
		wg.Wait()
		close(retryCh)
		retryWG.Wait()
		close(saveCh)
		saveWG.Wait()
	}

	shardTotal := cfg.ShardTotal
	if shardTotal < 1 {
		shardTotal = 1
	}
	shardIndex := cfg.ShardIndex
	if shardIndex < 0 || shardIndex >= shardTotal {
		shutdownWorkers()
		return fmt.Errorf("invalid shard index %d for total %d", shardIndex, shardTotal)
	}
	matcher := probe.NewKeywordMatcher(cfg.KeywordFilter)
	var rowIndex int
	var matchedByKeyword, skippedByKeyword int64
	dispatched := 0
	for _, inPath := range inputFiles {
		if ctx.Err() != nil || (cfg.MaxHosts > 0 && dispatched >= cfg.MaxHosts) {
			break
		}
		reader, openErr := model.NewJSONLZstdReaderWithKey(ctx, inPath, cfg.DecryptKey)
		if openErr != nil {
			shutdownWorkers()
			return fmt.Errorf("open harvest input %q: %w", inPath, openErr)
		}
		for {
			if ctx.Err() != nil {
				break
			}
			if cfg.MaxHosts > 0 && dispatched >= cfg.MaxHosts {
				break
			}
			rawLine, ok, readErr := reader.NextRaw(ctx)
			if readErr != nil {
				_ = reader.Close()
				shutdownWorkers()
				return fmt.Errorf("read candidate from %q: %w", inPath, readErr)
			}
			if !ok {
				break
			}
			if shardTotal > 1 {
				match := rowIndex%shardTotal == shardIndex
				rowIndex++
				if !match {
					continue
				}
			}
			var cand model.Candidate
			var decoded bool
			host, fastOK := model.ExtractJSONHostname(rawLine)
			if !fastOK {
				if unmarshalErr := json.Unmarshal(rawLine, &cand); unmarshalErr != nil {
					_ = reader.Close()
					shutdownWorkers()
					return fmt.Errorf("decode candidate from %q: %w", inPath, unmarshalErr)
				}
				host = cand.Hostname
				decoded = true
			}
			if matcher != nil {
				if !matcher.Match(host) {
					skippedByKeyword++
					if tracker != nil {
						tracker.RecordKeywordSkip()
					}
					continue
				}
				matchedByKeyword++
				if tracker != nil {
					tracker.RecordKeywordMatch()
				}
			}
			if cfg.Resume {
				done, checkErr := st.IsScanned(ctx, host)
				if checkErr != nil {
					recordErr(checkErr)
					continue
				}
				if done {
					continue
				}
			}
			if !decoded {
				if unmarshalErr := json.Unmarshal(rawLine, &cand); unmarshalErr != nil {
					_ = reader.Close()
					shutdownWorkers()
					return fmt.Errorf("decode candidate from %q: %w", inPath, unmarshalErr)
				}
			}
			select {
			case jobs <- workItem{hostname: cand.Hostname, origin: cand.Origin, attempt: 0}:
				dispatched++
			case <-ctx.Done():
			}
		}
		if closeErr := reader.Close(); closeErr != nil {
			recordErr(closeErr)
		}
	}

	close(jobs)
	wg.Wait()
	close(retryCh)
	retryWG.Wait()

	// Run a clean post-flush retry pass for transient jobs already due.
	if ctx.Err() == nil {
		due, dueErr := st.ListDueRetries(ctx, time.Now().UTC(), pCfg.GlobalConcurrency*2)
		if dueErr != nil {
			recordErr(dueErr)
		} else if len(due) > 0 {
			retryJobs := make(chan workItem, len(due))
			for _, job := range due {
				retryJobs <- workItem{hostname: job.Hostname, origin: job.Origin, attempt: job.Attempt}
			}
			close(retryJobs)
			var postRetriesMu sync.Mutex
			var postRetries []store.RetryRequest
			rWorkers := pCfg.GlobalConcurrency
			if rWorkers > len(due) {
				rWorkers = len(due)
			}
			var rWG sync.WaitGroup
			for i := 0; i < rWorkers; i++ {
				rWG.Add(1)
				go func() {
					defer rWG.Done()
					for item := range retryJobs {
						if ctx.Err() != nil {
							return
						}
						sess, sessErr := client.NewSession(ctx, item.hostname, item.origin)
						if sessErr != nil {
							if probe.IsPermanentSessionError(sessErr) {
								permDNSSkipped.Add(1)
								continue
							}
							postRetriesMu.Lock()
							postRetries = append(postRetries, store.RetryRequest{
								Hostname: item.hostname, Origin: item.origin, Attempt: item.attempt, Cause: sessErr,
							})
							postRetriesMu.Unlock()
							continue
						}
						res, evalErr := evaluate.Evaluate(ctx, sess, item.hostname, item.origin)
						sess.Close()
						if evalErr != nil {
							var tErr *evaluate.TransientError
							if errors.As(evalErr, &tErr) {
								postRetriesMu.Lock()
								postRetries = append(postRetries, store.RetryRequest{
									Hostname: item.hostname, Origin: item.origin, Attempt: item.attempt, RetryAfter: tErr.RetryAfter, Cause: tErr,
								})
								postRetriesMu.Unlock()
							} else {
								recordErr(evalErr)
							}
							continue
						}
						saveCh <- res
					}
				}()
			}
			rWG.Wait()
			if len(postRetries) > 0 && ctx.Err() == nil {
				recordErr(st.ScheduleRetriesBatch(ctx, postRetries))
			}
		}
	}

	close(saveCh)
	saveWG.Wait()
	if matcher != nil {
		fmt.Printf("keyword filter %q: matched=%d skipped=%d dispatched=%d perm_dns_skipped=%d\n",
			cfg.KeywordFilter, matchedByKeyword, skippedByKeyword, dispatched, permDNSSkipped.Load())
	} else if skipped := permDNSSkipped.Load(); skipped > 0 {
		fmt.Printf("probe complete: dispatched=%d perm_dns_skipped=%d\n", dispatched, skipped)
	}
	if strings.TrimSpace(cfg.ExportOut) != "" {
		outFile, createErr := os.Create(filepath.Clean(cfg.ExportOut))
		if createErr != nil {
			return fmt.Errorf("create export file %q: %w", cfg.ExportOut, createErr)
		}
		writeCtx := ctx
		var cancel context.CancelFunc
		if writeCtx.Err() != nil {
			writeCtx, cancel = context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
		}
		expErr := st.Export(writeCtx, outFile, "jsonl", "")
		if cancel != nil {
			cancel()
		}
		closeErr := outFile.Close()
		if expErr != nil {
			return fmt.Errorf("auto-export hits to %q: %w", cfg.ExportOut, expErr)
		}
		if closeErr != nil {
			return fmt.Errorf("close export file %q: %w", cfg.ExportOut, closeErr)
		}
	}
	return firstErr
}

func runExport(ctx context.Context, args []string) (retErr error) {
	flags := flag.NewFlagSet("export", flag.ContinueOnError)
	dbPath := flags.String("db", "prober.db", "SQLite database path")
	format := flags.String("format", "jsonl", "export format: jsonl or csv")
	verdict := flags.String("verdict", "", "optional verdict filter (PublicPurchaseCandidate|NeedsReview|WAF|Blocked)")
	outPath := flags.String("out", "-", "output file path, or - for stdout")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}

	st, err := store.Open(ctx, filepath.Clean(*dbPath))
	if err != nil {
		return err
	}
	defer func() {
		if closeErr := st.Close(); closeErr != nil && retErr == nil {
			retErr = closeErr
		}
	}()

	var w io.Writer = os.Stdout
	if *outPath != "" && *outPath != "-" {
		f, err := os.Create(filepath.Clean(*outPath))
		if err != nil {
			return fmt.Errorf("create export file %q: %w", *outPath, err)
		}
		defer func() {
			if closeErr := f.Close(); closeErr != nil && retErr == nil {
				retErr = closeErr
			}
		}()
		w = f
	}
	return st.Export(ctx, w, *format, *verdict)
}

func resolveHarvestInputs(raw string) ([]string, error) {
	cleaned := strings.TrimSpace(raw)
	if cleaned == "" {
		return nil, errors.New("input path is empty")
	}
	if strings.ContainsAny(cleaned, "*?[") {
		matches, err := filepath.Glob(cleaned)
		if err != nil {
			return nil, fmt.Errorf("glob %q: %w", cleaned, err)
		}
		if len(matches) == 0 {
			return nil, fmt.Errorf("no harvest files matched pattern %q", cleaned)
		}
		sort.Strings(matches)
		return matches, nil
	}
	info, err := os.Stat(cleaned)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return []string{filepath.Clean(cleaned)}, nil
	}
	entries, err := os.ReadDir(cleaned)
	if err != nil {
		return nil, err
	}
	var files []string
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		lower := strings.ToLower(entry.Name())
		if strings.HasSuffix(lower, ".jsonl.zst") || strings.HasSuffix(lower, ".jsonl.zst.enc") {
			files = append(files, filepath.Join(cleaned, entry.Name()))
		}
	}
	if len(files) == 0 {
		return nil, fmt.Errorf("directory %q contains no .jsonl.zst or .jsonl.zst.enc files", cleaned)
	}
	sort.Strings(files)
	return files, nil
}

func runFilter(ctx context.Context, args []string) (retErr error) {
	flags := flag.NewFlagSet("filter", flag.ContinueOnError)
	inputPath := flags.String("input", "", "input harvest file, directory, or glob pattern (.jsonl.zst / .jsonl.zst.enc)")
	decryptKey := flags.String("decrypt-key", "", "AES-256-CBC passphrase for .enc harvest input (defaults to ARTIFACT_KEY env)")
	keywordFilter := flags.String("keyword-filter", "ai", "hostname keyword whitelist (\"ai\", comma-separated terms, or empty to merge all)")
	outPath := flags.String("out", "", "output .jsonl.zst path")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if strings.TrimSpace(*inputPath) == "" {
		return errors.New("prober filter: --input is required")
	}
	if strings.TrimSpace(*outPath) == "" {
		return errors.New("prober filter: --out is required")
	}
	inputFiles, err := resolveHarvestInputs(*inputPath)
	if err != nil {
		return fmt.Errorf("resolve harvest input: %w", err)
	}
	writer, err := model.NewJSONLZstdWriter(ctx, filepath.Clean(*outPath))
	if err != nil {
		return fmt.Errorf("create filtered output %q: %w", *outPath, err)
	}
	defer func() {
		if closeErr := writer.Close(); closeErr != nil && retErr == nil {
			retErr = closeErr
		}
	}()

	matcher := probe.NewKeywordMatcher(*keywordFilter)
	var matched, skipped int64
	for _, inPath := range inputFiles {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		reader, openErr := model.NewJSONLZstdReaderWithKey(ctx, inPath, *decryptKey)
		if openErr != nil {
			return fmt.Errorf("open harvest input %q: %w", inPath, openErr)
		}
		for {
			rawLine, ok, readErr := reader.NextRaw(ctx)
			if readErr != nil {
				_ = reader.Close()
				return fmt.Errorf("read candidate from %q: %w", inPath, readErr)
			}
			if !ok {
				break
			}
			if matcher != nil {
				host, fastOK := model.ExtractJSONHostname(rawLine)
				if !fastOK {
					var cand model.Candidate
					if unmarshalErr := json.Unmarshal(rawLine, &cand); unmarshalErr != nil {
						_ = reader.Close()
						return fmt.Errorf("decode candidate from %q: %w", inPath, unmarshalErr)
					}
					host = cand.Hostname
				}
				if !matcher.Match(host) {
					skipped++
					continue
				}
			}
			if writeErr := writer.WriteRaw(ctx, rawLine); writeErr != nil {
				_ = reader.Close()
				return fmt.Errorf("write filtered candidate: %w", writeErr)
			}
			matched++
		}
		if closeErr := reader.Close(); closeErr != nil {
			return fmt.Errorf("close harvest input %q: %w", inPath, closeErr)
		}
	}
	fmt.Printf("filter %q: matched=%d skipped=%d out=%s\n", *keywordFilter, matched, skipped, filepath.Clean(*outPath))
	return nil
}

func runCluster(ctx context.Context, args []string) error {
	flags := flag.NewFlagSet("cluster", flag.ContinueOnError)
	inputPath := flags.String("input", "", "input probe results file, directory, or glob pattern (.jsonl / .jsonl.enc)")
	decryptKey := flags.String("decrypt-key", "", "AES-256-CBC passphrase for .enc input (defaults to ARTIFACT_KEY env)")
	verdict := flags.String("verdict", string(evaluate.VerdictPublicPurchaseCandidate), "verdict filter for clustering (empty=PublicPurchaseCandidate, *=all)")
	outMerged := flags.String("out-merged", "", "optional output path for deduplicated merged JSONL")
	outClustered := flags.String("out-clustered", "", "optional output path for full same-backend clustered CSV")
	outPro := flags.String("out-pro", "", "optional output path for deduplicated unique-backend online-Pro-car CSV")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if strings.TrimSpace(*inputPath) == "" {
		return errors.New("prober cluster: --input is required")
	}
	files, err := cluster.ResolveInputFiles(*inputPath)
	if err != nil {
		return fmt.Errorf("resolve cluster inputs: %w", err)
	}
	records, totalRows, err := cluster.ReadRecords(ctx, files, *decryptKey)
	if err != nil {
		return err
	}
	groups := cluster.BuildClusters(records, *verdict)
	summary := cluster.ComputeSummary(totalRows, records, groups)

	writeFile := func(path string, fn func(io.Writer) error) (retErr error) {
		f, createErr := os.Create(filepath.Clean(path))
		if createErr != nil {
			return fmt.Errorf("create %q: %w", path, createErr)
		}
		defer func() {
			if closeErr := f.Close(); closeErr != nil && retErr == nil {
				retErr = fmt.Errorf("close %q: %w", path, closeErr)
			}
		}()
		return fn(f)
	}

	if strings.TrimSpace(*outMerged) != "" {
		if err := writeFile(*outMerged, func(w io.Writer) error {
			return cluster.WriteMergedJSONL(w, records)
		}); err != nil {
			return err
		}
	}
	if strings.TrimSpace(*outClustered) != "" {
		if err := writeFile(*outClustered, func(w io.Writer) error {
			return cluster.WriteClusteredCSV(w, groups)
		}); err != nil {
			return err
		}
	}
	if strings.TrimSpace(*outPro) != "" {
		if err := writeFile(*outPro, func(w io.Writer) error {
			return cluster.WriteUniqueProCSV(w, groups)
		}); err != nil {
			return err
		}
	}

	fmt.Printf("cluster complete: input_rows=%d unique_hosts=%d clustered=%d unique_backends=%d pro_backends=%d online_pro_backends=%d verdicts=%v\n",
		summary.InputRows, summary.UniqueHosts, summary.ClusteredHosts, summary.UniqueBackends,
		summary.ProBackends, summary.OnlineProBackend, summary.VerdictCounts)
	return nil
}
