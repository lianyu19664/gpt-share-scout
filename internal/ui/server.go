// Package ui provides an embedded localhost-only web dashboard for Stage 4
// edge probing with SSE live metrics, start/stop controls, and direct exports.
package ui

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"gpt-share-scout/internal/evaluate"
	"gpt-share-scout/internal/store"
)

//go:embed web/index.html
var webAssets embed.FS

// RunConfig carries parameters submitted by the UI to start a probe run.
type RunConfig struct {
	Input         string `json:"input"`
	DecryptKey    string `json:"decrypt_key"`
	DB            string `json:"db"`
	Concurrency   int    `json:"concurrency"`
	DNSServers    string `json:"dns_servers"`
	Resume        bool   `json:"resume"`
	SkipWAFStore  bool   `json:"skip_waf_store"`
	MaxHosts      int    `json:"max_hosts"`
	ShardIndex    int    `json:"shard_index"`
	ShardTotal    int    `json:"shard_total"`
	ExportOut     string `json:"export_out"`
	KeywordFilter string `json:"keyword_filter"`
}

// RecentItem is a compact non-Unknown hit shown in the live dashboard table.
type RecentItem struct {
	Time           string `json:"time"`
	Hostname       string `json:"hostname"`
	Verdict        string `json:"verdict"`
	BackendVersion string `json:"backend_version,omitempty"`
	Theme          string `json:"theme,omitempty"`
	ChatGPTTier    string `json:"chatgpt_tier,omitempty"`
	UsageLevel     string `json:"usage_level,omitempty"`
	Reason         string `json:"reason,omitempty"`
}

// ErrorCount summarizes a normalized retry/transport error reason and its count.
type ErrorCount struct {
	Message string `json:"message"`
	Count   int64  `json:"count"`
}

// Snapshot is the JSON state broadcast over SSE and /api/state.
type Snapshot struct {
	Running                 bool         `json:"running"`
	Scanned                 int64        `json:"scanned"`
	RatePerSec              float64      `json:"rate_per_sec"`
	ActiveWorkers           int64        `json:"active_workers"`
	PublicPurchaseCandidate int64        `json:"public_purchase_candidate"`
	NeedsReview             int64        `json:"needs_review"`
	WAF                     int64        `json:"waf"`
	Blocked                 int64        `json:"blocked"`
	Unknown                 int64        `json:"unknown"`
	RetryScheduled          int64        `json:"retry_scheduled"`
	KeywordMatched          int64        `json:"keyword_matched"`
	KeywordSkipped          int64        `json:"keyword_skipped"`
	TopErrors               []ErrorCount `json:"top_errors,omitempty"`
	LastError               string       `json:"last_error,omitempty"`
	Recent                  []RecentItem `json:"recent"`
}

// Tracker records live thread-safe probing telemetry for the dashboard.
type Tracker struct {
	running        atomic.Bool
	scanned        atomic.Int64
	activeWorkers  atomic.Int64
	buyCount       atomic.Int64
	reviewCount    atomic.Int64
	wafCount       atomic.Int64
	blockedCount   atomic.Int64
	unknownCount   atomic.Int64
	retryScheduled atomic.Int64
	keywordMatched atomic.Int64
	keywordSkipped atomic.Int64

	mu        sync.Mutex
	startedAt time.Time
	lastError string
	recent    []RecentItem
	errCounts map[string]int64
}

// NewTracker constructs a fresh telemetry tracker.
func NewTracker() *Tracker {
	return &Tracker{
		recent:    make([]RecentItem, 0, 100),
		errCounts: make(map[string]int64),
	}
}

// ResetForRun clears counters when a new probe run begins.
func (t *Tracker) ResetForRun() {
	t.scanned.Store(0)
	t.activeWorkers.Store(0)
	t.buyCount.Store(0)
	t.reviewCount.Store(0)
	t.wafCount.Store(0)
	t.blockedCount.Store(0)
	t.unknownCount.Store(0)
	t.retryScheduled.Store(0)
	t.keywordMatched.Store(0)
	t.keywordSkipped.Store(0)
	t.running.Store(true)

	t.mu.Lock()
	t.startedAt = time.Now()
	t.lastError = ""
	t.recent = t.recent[:0]
	clear(t.errCounts)
	t.mu.Unlock()
}

// MarkStopped marks the active run complete and records any terminal error.
func (t *Tracker) MarkStopped(err error) {
	t.running.Store(false)
	t.activeWorkers.Store(0)
	if err != nil && !errors.Is(err, context.Canceled) {
		t.mu.Lock()
		t.lastError = err.Error()
		t.mu.Unlock()
	}
}

// WorkerEnter increments the active worker gauge.
func (t *Tracker) WorkerEnter() { t.activeWorkers.Add(1) }

// WorkerLeave decrements the active worker gauge.
func (t *Tracker) WorkerLeave() { t.activeWorkers.Add(-1) }

// RecordRetry increments the scheduled retry counter.
func (t *Tracker) RecordRetry() { t.retryScheduled.Add(1) }

// RecordKeywordMatch increments the keyword whitelist match counter.
func (t *Tracker) RecordKeywordMatch() { t.keywordMatched.Add(1) }

// RecordKeywordSkip increments the keyword whitelist skip counter.
func (t *Tracker) RecordKeywordSkip() { t.keywordSkipped.Add(1) }

// RecordRetryError increments the retry counter and tallies a normalized error bucket.
func (t *Tracker) RecordRetryError(err error) {
	t.retryScheduled.Add(1)
	if err == nil {
		return
	}
	bucket := normalizeRetryError(err)
	t.mu.Lock()
	if t.errCounts == nil {
		t.errCounts = make(map[string]int64)
	}
	if _, exists := t.errCounts[bucket]; exists || len(t.errCounts) < 50 {
		t.errCounts[bucket]++
	} else {
		t.errCounts["其他错误"]++
	}
	t.mu.Unlock()
}

func normalizeRetryError(err error) string {
	raw := strings.TrimSpace(err.Error())
	lower := strings.ToLower(raw)
	switch {
	case strings.Contains(lower, "dns name does not exist") || strings.Contains(lower, "nxdomain"):
		return "DNS: 域名不存在 (NXDOMAIN)"
	case strings.Contains(lower, "dns apex is known dead"):
		return "DNS: 主域已标记不可达 (DeadApex)"
	case strings.Contains(lower, "no public unicast") || strings.Contains(lower, "no public addresses"):
		return "DNS: 无公网 IP 地址"
	case strings.Contains(lower, "no such host"):
		return "DNS: 无法解析主机 (no such host)"
	case strings.Contains(lower, "i/o timeout") || strings.Contains(lower, "context deadline exceeded") || strings.Contains(lower, "client.timeout"):
		if strings.Contains(lower, "dns ") || strings.Contains(lower, "resolve ") {
			return "DNS: 解析超时"
		}
		return "HTTPS: 连接或请求超时"
	case strings.Contains(lower, "connection refused"):
		return "HTTPS: 连接被拒绝 (connection refused)"
	case strings.Contains(lower, "connection reset"):
		return "HTTPS: 连接被重置 (connection reset)"
	case strings.Contains(lower, "tls:") || strings.Contains(lower, "x509:"):
		return "TLS: 证书校验或握手失败"
	case strings.Contains(lower, "too many open files"):
		return "系统: 文件句柄耗尽 (too many open files)"
	case strings.Contains(lower, "wsaenobufs") || strings.Contains(lower, "no buffer space"):
		return "系统: 临时端口/缓冲区耗尽 (ENOBUFS)"
	case strings.Contains(lower, "http_429") || strings.Contains(lower, "rate_limited"):
		return "HTTP 429: 触发限流"
	case strings.Contains(lower, "http_503"):
		return "HTTP 503: 服务不可用"
	case strings.Contains(lower, "eof"):
		return "HTTPS: 对端提前断开 (EOF)"
	}
	runes := []rune(raw)
	if len(runes) > 96 {
		return string(runes[:96]) + "..."
	}
	return raw
}

// RecordResult updates verdict counters and appends non-Unknown hits to the ring buffer.
func (t *Tracker) RecordResult(res evaluate.Result) {
	t.scanned.Add(1)
	switch res.Verdict {
	case evaluate.VerdictPublicPurchaseCandidate:
		t.buyCount.Add(1)
	case evaluate.VerdictNeedsReview:
		t.reviewCount.Add(1)
	case evaluate.VerdictWAF:
		t.wafCount.Add(1)
	case evaluate.VerdictBlocked:
		t.blockedCount.Add(1)
	default:
		t.unknownCount.Add(1)
		return
	}

	item := RecentItem{
		Time:           time.Now().Format("15:04:05"),
		Hostname:       res.Hostname,
		Verdict:        string(res.Verdict),
		BackendVersion: res.Evidence.BackendVersion,
		Theme:          res.Evidence.Theme,
		ChatGPTTier:    res.Evidence.ChatGPTTier,
		UsageLevel:     res.Evidence.UsageLevel,
		Reason:         res.Reason,
	}
	t.mu.Lock()
	t.recent = append([]RecentItem{item}, t.recent...)
	if len(t.recent) > 100 {
		t.recent = t.recent[:100]
	}
	t.mu.Unlock()
}

// Snapshot returns a consistent JSON-serializable view of current metrics.
func (t *Tracker) Snapshot() Snapshot {
	t.mu.Lock()
	started := t.startedAt
	lastErr := t.lastError
	recentCopy := make([]RecentItem, len(t.recent))
	copy(recentCopy, t.recent)
	topErrors := make([]ErrorCount, 0, len(t.errCounts))
	for msg, cnt := range t.errCounts {
		topErrors = append(topErrors, ErrorCount{Message: msg, Count: cnt})
	}
	t.mu.Unlock()

	sort.Slice(topErrors, func(i, j int) bool {
		if topErrors[i].Count != topErrors[j].Count {
			return topErrors[i].Count > topErrors[j].Count
		}
		return topErrors[i].Message < topErrors[j].Message
	})
	if len(topErrors) > 5 {
		topErrors = topErrors[:5]
	}

	scanned := t.scanned.Load()
	var rate float64
	if !started.IsZero() {
		if elapsed := time.Since(started).Seconds(); elapsed > 0.1 {
			rate = float64(scanned) / elapsed
		}
	}
	return Snapshot{
		Running:                 t.running.Load(),
		Scanned:                 scanned,
		RatePerSec:              rate,
		ActiveWorkers:           t.activeWorkers.Load(),
		PublicPurchaseCandidate: t.buyCount.Load(),
		NeedsReview:             t.reviewCount.Load(),
		WAF:                     t.wafCount.Load(),
		Blocked:                 t.blockedCount.Load(),
		Unknown:                 t.unknownCount.Load(),
		RetryScheduled:          t.retryScheduled.Load(),
		KeywordMatched:          t.keywordMatched.Load(),
		KeywordSkipped:          t.keywordSkipped.Load(),
		TopErrors:               topErrors,
		LastError:               lastErr,
		Recent:                  recentCopy,
	}
}

// RunFunc executes a probe run driven by the dashboard start button.
type RunFunc func(ctx context.Context, cfg RunConfig, tracker *Tracker) error

// Server serves the embedded local Web UI and control APIs on loopback only.
type Server struct {
	tracker   *Tracker
	runner    RunFunc
	defaultDB string

	mu        sync.Mutex
	runCancel context.CancelFunc
	runDone   chan struct{}
}

// NewServer constructs a UI server bound to runner.
func NewServer(runner RunFunc, defaultDB string) *Server {
	if strings.TrimSpace(defaultDB) == "" {
		defaultDB = "prober.db"
	}
	return &Server{
		tracker:   NewTracker(),
		runner:    runner,
		defaultDB: defaultDB,
	}
}

// ValidateLoopbackAddr ensures the UI never binds to non-loopback interfaces.
func ValidateLoopbackAddr(addr string) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("invalid listen address %q: %w", addr, err)
	}
	if strings.EqualFold(host, "localhost") {
		return nil
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return fmt.Errorf("UI listen address %q must be a loopback address (e.g. 127.0.0.1:0)", addr)
	}
	return nil
}

// Handler returns the HTTP handler for the embedded UI and API routes.
func (s *Server) Handler(parentCtx context.Context) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", s.handleIndex)
	mux.HandleFunc("/api/state", s.handleState)
	mux.HandleFunc("/api/events", s.handleEvents)
	mux.HandleFunc("/api/start", func(w http.ResponseWriter, r *http.Request) {
		s.handleStart(parentCtx, w, r)
	})
	mux.HandleFunc("/api/stop", s.handleStop)
	mux.HandleFunc("/api/export", s.handleExport)
	return mux
}

// Serve binds addr on loopback, optionally opens the system browser, and runs until ctx is canceled.
func (s *Server) Serve(ctx context.Context, addr string, autoOpenBrowser bool) error {
	if err := ValidateLoopbackAddr(addr); err != nil {
		return err
	}
	lc := net.ListenConfig{}
	ln, err := lc.Listen(ctx, "tcp", addr)
	if err != nil {
		return fmt.Errorf("listen UI %q: %w", addr, err)
	}
	url := "http://" + ln.Addr().String()
	fmt.Printf("Prober UI listening on %s\n", url)
	if autoOpenBrowser {
		go openBrowser(ctx, url)
	}

	httpSrv := &http.Server{
		Handler:           s.Handler(ctx),
		ReadHeaderTimeout: 10 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		if serveErr := httpSrv.Serve(ln); serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			errCh <- serveErr
			return
		}
		errCh <- nil
	}()

	select {
	case <-ctx.Done():
		s.stopActiveRun()
		shutdownCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		if err := httpSrv.Shutdown(shutdownCtx); err != nil {
			return fmt.Errorf("shutdown UI server: %w", err)
		}
		return <-errCh
	case err := <-errCh:
		s.stopActiveRun()
		return err
	}
}

func (s *Server) handleIndex(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	data, err := webAssets.ReadFile("web/index.html")
	if err != nil {
		http.Error(w, "ui asset missing", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write(data)
}

func (s *Server) handleState(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(s.tracker.Snapshot())
}

func (s *Server) handleEvents(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")

	writeSnapshot := func() bool {
		payload, err := json.Marshal(s.tracker.Snapshot())
		if err != nil {
			return false
		}
		if _, err := fmt.Fprintf(w, "data: %s\n\n", payload); err != nil {
			return false
		}
		flusher.Flush()
		return true
	}

	if !writeSnapshot() {
		return
	}
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case <-ticker.C:
			if !writeSnapshot() {
				return
			}
		}
	}
}

func (s *Server) handleStart(parentCtx context.Context, w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var cfg RunConfig
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64*1024)).Decode(&cfg); err != nil {
		http.Error(w, "invalid request JSON: "+err.Error(), http.StatusBadRequest)
		return
	}
	if strings.TrimSpace(cfg.Input) == "" {
		http.Error(w, "请输入交付包路径 (--input)", http.StatusBadRequest)
		return
	}
	if strings.TrimSpace(cfg.DB) == "" {
		cfg.DB = s.defaultDB
	}

	s.mu.Lock()
	if s.runCancel != nil {
		s.mu.Unlock()
		http.Error(w, "已有探测任务正在运行", http.StatusConflict)
		return
	}
	runCtx, cancel := context.WithCancel(parentCtx)
	done := make(chan struct{})
	s.runCancel = cancel
	s.runDone = done
	s.tracker.ResetForRun()
	s.mu.Unlock()

	go func() {
		defer close(done)
		err := s.runner(runCtx, cfg, s.tracker)
		s.tracker.MarkStopped(err)
		s.mu.Lock()
		s.runCancel = nil
		s.runDone = nil
		s.mu.Unlock()
		cancel()
	}()

	w.WriteHeader(http.StatusAccepted)
	_, _ = w.Write([]byte("started"))
}

func (s *Server) handleStop(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	s.stopActiveRun()
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("stopped"))
}

func (s *Server) stopActiveRun() {
	s.mu.Lock()
	cancel := s.runCancel
	done := s.runDone
	s.mu.Unlock()
	if cancel != nil {
		cancel()
		if done != nil {
			select {
			case <-done:
			case <-time.After(5 * time.Second):
			}
		}
	}
}

func (s *Server) handleExport(w http.ResponseWriter, r *http.Request) {
	dbPath := strings.TrimSpace(r.URL.Query().Get("db"))
	if dbPath == "" {
		dbPath = s.defaultDB
	}
	format := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("format")))
	if format == "" {
		format = "csv"
	}
	verdict := strings.TrimSpace(r.URL.Query().Get("verdict"))

	st, err := store.Open(r.Context(), filepath.Clean(dbPath))
	if err != nil {
		http.Error(w, "open database failed: "+err.Error(), http.StatusBadRequest)
		return
	}
	defer func() { _ = st.Close() }()

	ext := format
	if format == "csv" {
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	} else {
		w.Header().Set("Content-Type", "application/x-ndjson; charset=utf-8")
	}
	name := "prober_export"
	if verdict != "" {
		name += "_" + strings.ToLower(verdict)
	}
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", name+"."+ext))
	if err := st.Export(r.Context(), w, format, verdict); err != nil {
		http.Error(w, "export failed: "+err.Error(), http.StatusInternalServerError)
	}
}

func openBrowser(ctx context.Context, targetURL string) {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		cmd = exec.CommandContext(ctx, "rundll32", "url.dll,FileProtocolHandler", targetURL)
	case "darwin":
		cmd = exec.CommandContext(ctx, "open", targetURL)
	default:
		cmd = exec.CommandContext(ctx, "xdg-open", targetURL)
	}
	_ = cmd.Start()
}
