// Command prober runs Stage 4 edge HTTPS probing against a Stage 3 harvest
// package (harvest_<run_id>.jsonl.zst) and exports classified targets.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"gpt-share-scout/internal/evaluate"
	"gpt-share-scout/internal/model"
	"gpt-share-scout/internal/probe"
	"gpt-share-scout/internal/store"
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
		return runProbe(ctx, args[1:])
	case "export":
		return runExport(ctx, args[1:])
	case "help", "--help", "-h":
		fmt.Println("usage: prober <run|export> [flags]")
		return nil
	default:
		return fmt.Errorf("unknown subcommand %q\n%w", args[0], usageError())
	}
}

func usageError() error {
	return errors.New("usage: prober <run|export> [flags]")
}

func runProbe(ctx context.Context, args []string) (retErr error) {
	flags := flag.NewFlagSet("run", flag.ContinueOnError)
	inputPath := flags.String("input", "", "input harvest_<run_id>.jsonl.zst path")
	dbPath := flags.String("db", "prober.db", "SQLite database path")
	concurrency := flags.Int("concurrency", 256, "maximum concurrent probes")
	dnsServers := flags.String("dns-servers", "", "comma-separated upstream DNS servers (host:port)")
	resume := flags.Bool("resume", true, "skip hostnames already completed in SQLite")
	skipWAFStore := flags.Bool("skip-waf-store", false, "do not persist WAF verdict rows into results table")
	maxHosts := flags.Int("max-hosts", 0, "maximum candidates to process (0 = unlimited)")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if strings.TrimSpace(*inputPath) == "" {
		return errors.New("prober run: --input is required")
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

	pCfg := probe.DefaultConfig()
	if *concurrency > 0 {
		pCfg.GlobalConcurrency = *concurrency
	}
	if strings.TrimSpace(*dnsServers) != "" {
		for _, part := range strings.Split(*dnsServers, ",") {
			if trimmed := strings.TrimSpace(part); trimmed != "" {
				pCfg.DNSServers = append(pCfg.DNSServers, trimmed)
			}
		}
	}
	client, err := probe.NewClient(pCfg)
	if err != nil {
		return err
	}

	reader, err := model.NewJSONLZstdReader(ctx, filepath.Clean(*inputPath))
	if err != nil {
		return fmt.Errorf("open harvest input: %w", err)
	}
	defer func() {
		if closeErr := reader.Close(); closeErr != nil && retErr == nil {
			retErr = closeErr
		}
	}()

	type workItem struct {
		hostname string
		origin   string
		attempt  int
	}
	jobs := make(chan workItem, pCfg.GlobalConcurrency*2)
	var wg sync.WaitGroup
	var errMu sync.Mutex
	var firstErr error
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

	worker := func() {
		defer wg.Done()
		for item := range jobs {
			if ctx.Err() != nil {
				return
			}
			if client.IsWildcardSuppressed(item.hostname) {
				continue
			}
			sess, err := client.NewSession(ctx, item.hostname, item.origin)
			if err != nil {
				_, schedErr := st.ScheduleRetry(ctx, item.hostname, item.origin, item.attempt, 0, err)
				recordErr(schedErr)
				continue
			}
			res, evalErr := evaluate.Evaluate(ctx, sess, item.hostname, item.origin)
			sess.Close()

			if evalErr != nil {
				var tErr *evaluate.TransientError
				if errors.As(evalErr, &tErr) {
					_, schedErr := st.ScheduleRetry(ctx, item.hostname, item.origin, item.attempt, tErr.RetryAfter, tErr)
					recordErr(schedErr)
					continue
				}
				recordErr(evalErr)
				continue
			}
			if saveErr := st.SaveResult(ctx, res, *skipWAFStore); saveErr != nil {
				recordErr(saveErr)
			}
		}
	}

	for i := 0; i < pCfg.GlobalConcurrency; i++ {
		wg.Add(1)
		go worker()
	}

	dispatched := 0
	for {
		if ctx.Err() != nil {
			break
		}
		if *maxHosts > 0 && dispatched >= *maxHosts {
			break
		}
		var cand model.Candidate
		ok, err := reader.Next(ctx, &cand)
		if err != nil {
			close(jobs)
			wg.Wait()
			return fmt.Errorf("read candidate: %w", err)
		}
		if !ok {
			break
		}
		if *resume {
			done, checkErr := st.IsScanned(ctx, cand.Hostname)
			if checkErr != nil {
				recordErr(checkErr)
				continue
			}
			if done {
				continue
			}
		}
		select {
		case jobs <- workItem{hostname: cand.Hostname, origin: cand.Origin, attempt: 0}:
			dispatched++
		case <-ctx.Done():
		}
	}

	// Drain any immediately due retry jobs before shutdown if context is still active.
	if ctx.Err() == nil {
		due, dueErr := st.ListDueRetries(ctx, time.Now().UTC(), pCfg.GlobalConcurrency)
		if dueErr != nil {
			recordErr(dueErr)
		} else {
			for _, job := range due {
				select {
				case jobs <- workItem{hostname: job.Hostname, origin: job.Origin, attempt: job.Attempt}:
				case <-ctx.Done():
				}
			}
		}
	}

	close(jobs)
	wg.Wait()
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
