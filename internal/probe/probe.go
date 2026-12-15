// Package probe provides a controlled HTTPS transport for Stage 4 edge probing
// with session-scoped per-hostname DNS pinning, two-tier concurrency limiting,
// CDN prefix exemption, 4 KiB fast truncation, and WAF response classification.
package probe

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/publicsuffix"

	"gpt-share-scout/internal/dns"
	"gpt-share-scout/internal/evaluate"
)

const (
	defaultGlobalConcurrency = 256
	defaultPerIPConcurrency  = 8
	perIPShardCount          = 4096
	defaultConnectTimeout    = 1500 * time.Millisecond
	defaultRequestTimeout    = 3 * time.Second
	fastTruncateLimit        = 4 * 1024
	maxBodyLimit             = 512 * 1024
	wildcardDenyTTL          = 900 * time.Second
	maxWildcardDenyEntries   = 65536
	wildcardTriggerThreshold = 12
	proberUserAgent          = "gpt-share-scout-prober/1.0"
)

// ErrPermanentSession marks deterministic session setup failures (e.g. invalid
// origin or non-public IP literal) that should not be scheduled for retry.
var ErrPermanentSession = errors.New("permanent session setup failure")

// IsPermanentSessionError reports whether err is a deterministic DNS or session
// setup failure that will not succeed on retry.
func IsPermanentSessionError(err error) bool {
	if err == nil {
		return false
	}
	return errors.Is(err, ErrPermanentSession) || dns.IsPermanentError(err)
}

type sessionCtxKey struct{}

// Config controls concurrency, DNS resolution, and safety limits for Client.
type Config struct {
	DNSServers        []string
	GlobalConcurrency int
	PerIPConcurrency  int
	ConnectTimeout    time.Duration
	RequestTimeout    time.Duration
	TLSClientConfig   *tls.Config
	// AllowLoopback permits 127.0.0.1/::1 strictly for local httptest suites.
	AllowLoopback bool
}

// DefaultConfig returns production defaults for Windows/Linux edge probing.
func DefaultConfig() Config {
	return Config{
		GlobalConcurrency: defaultGlobalConcurrency,
		PerIPConcurrency:  defaultPerIPConcurrency,
		ConnectTimeout:    defaultConnectTimeout,
		RequestTimeout:    defaultRequestTimeout,
	}
}

// Client manages shared concurrency pools, transport, DNS resolution, CDN
// exemptions, and wildcard suppression across all host sessions.
type Client struct {
	cfg           Config
	dnsProber     *dns.Prober
	dialer        *net.Dialer
	transport     *http.Transport
	globalSem     chan struct{}
	perIPShards   [perIPShardCount]chan struct{}
	wildcardMu    sync.Mutex
	wildcardDeny  map[string]time.Time
	wildcardHits  map[string]int
	cdnPrefixesV4 []netip.Prefix
	cdnPrefixesV6 []netip.Prefix
}

// NewClient constructs a production probing client with a shared HTTP transport.
func NewClient(cfg Config) (*Client, error) {
	if cfg.GlobalConcurrency <= 0 {
		cfg.GlobalConcurrency = defaultGlobalConcurrency
	}
	if cfg.PerIPConcurrency <= 0 {
		cfg.PerIPConcurrency = defaultPerIPConcurrency
	}
	if cfg.ConnectTimeout <= 0 {
		cfg.ConnectTimeout = defaultConnectTimeout
	}
	if cfg.RequestTimeout <= 0 {
		cfg.RequestTimeout = defaultRequestTimeout
	}
	dnsCfg := dns.DefaultConfig()
	if len(cfg.DNSServers) > 0 {
		dnsCfg.Servers = cfg.DNSServers
	}
	prober, err := dns.NewProber(dnsCfg)
	if err != nil {
		return nil, fmt.Errorf("init probe DNS resolver: %w", err)
	}
	v4CDN, v6CDN := defaultCDNPrefixesSplit()
	c := &Client{
		cfg:           cfg,
		dnsProber:     prober,
		dialer:        &net.Dialer{Timeout: cfg.ConnectTimeout, KeepAlive: 15 * time.Second},
		globalSem:     make(chan struct{}, cfg.GlobalConcurrency),
		wildcardDeny:  make(map[string]time.Time),
		wildcardHits:  make(map[string]int),
		cdnPrefixesV4: v4CDN,
		cdnPrefixesV6: v6CDN,
	}
	for i := range c.perIPShards {
		c.perIPShards[i] = make(chan struct{}, cfg.PerIPConcurrency)
	}
	maxIdle := cfg.GlobalConcurrency * 2
	if maxIdle < 256 {
		maxIdle = 256
	}
	c.transport = &http.Transport{
		Proxy:                 nil,
		DialContext:           c.dialPinned,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          maxIdle,
		MaxIdleConnsPerHost:   4,
		IdleConnTimeout:       15 * time.Second,
		TLSHandshakeTimeout:   cfg.ConnectTimeout,
		ResponseHeaderTimeout: cfg.RequestTimeout,
		TLSClientConfig:       cfg.TLSClientConfig,
	}
	return c, nil
}

// Close releases idle connections held by the shared client transport.
func (c *Client) Close() {
	if c != nil && c.transport != nil {
		c.transport.CloseIdleConnections()
	}
}

// IsWildcardSuppressed reports whether the apex domain is currently suppressed.
func (c *Client) IsWildcardSuppressed(hostname string) bool {
	apex := apexDomain(hostname)
	c.wildcardMu.Lock()
	defer c.wildcardMu.Unlock()
	exp, ok := c.wildcardDeny[apex]
	if !ok {
		return false
	}
	if time.Now().After(exp) {
		delete(c.wildcardDeny, apex)
		return false
	}
	return true
}

// SuppressWildcard blocks non-target wildcard apexes for 900 seconds.
// Callers must never invoke this for WAFChallenge responses.
func (c *Client) SuppressWildcard(hostname string) {
	apex := apexDomain(hostname)
	now := time.Now()
	c.wildcardMu.Lock()
	if len(c.wildcardDeny) >= maxWildcardDenyEntries {
		for k, exp := range c.wildcardDeny {
			if now.After(exp) {
				delete(c.wildcardDeny, k)
			}
		}
		if len(c.wildcardDeny) >= maxWildcardDenyEntries {
			clear(c.wildcardDeny)
		}
	}
	c.wildcardDeny[apex] = now.Add(wildcardDenyTTL)
	c.wildcardMu.Unlock()
}

// RecordNonTargetHost tracks repeated Unknown responses on the same (apex, non-CDN IP)
// pair and suppresses noisy wildcard apexes after reaching wildcardTriggerThreshold.
// Callers must never invoke this for WAF, Blocked, or confirmed target verdicts.
func (c *Client) RecordNonTargetHost(hostname, nonCDNOriginIP string) {
	if strings.TrimSpace(nonCDNOriginIP) == "" {
		return
	}
	apex := apexDomain(hostname)
	key := apex + "|" + nonCDNOriginIP
	c.wildcardMu.Lock()
	if len(c.wildcardHits) >= maxWildcardDenyEntries {
		clear(c.wildcardHits)
	}
	c.wildcardHits[key]++
	triggered := c.wildcardHits[key] >= wildcardTriggerThreshold
	if triggered {
		delete(c.wildcardHits, key)
	}
	c.wildcardMu.Unlock()
	if triggered {
		c.SuppressWildcard(hostname)
	}
}

// ResetWildcardCounter clears suppression counters when an apex yields a real target or WAF.
func (c *Client) ResetWildcardCounter(hostname, nonCDNOriginIP string) {
	if strings.TrimSpace(nonCDNOriginIP) == "" {
		return
	}
	apex := apexDomain(hostname)
	key := apex + "|" + nonCDNOriginIP
	c.wildcardMu.Lock()
	delete(c.wildcardHits, key)
	c.wildcardMu.Unlock()
}

// IsCDNAddress reports whether addr belongs to an exempt shared CDN CIDR.
func (c *Client) IsCDNAddress(addr netip.Addr) bool {
	addr = addr.Unmap()
	if addr.Is4() {
		for _, p := range c.cdnPrefixesV4 {
			if p.Contains(addr) {
				return true
			}
		}
		return false
	}
	for _, p := range c.cdnPrefixesV6 {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// Session pins resolved public IPs for one target hostname and its same-eTLD+1 redirects.
type Session struct {
	client     *Client
	baseURL    *url.URL
	apex       string
	mu         sync.RWMutex
	pinned     map[string][]netip.Addr
	httpClient *http.Client
}

// NewSession resolves and pins the initial hostname and returns a Fetcher session.
func (c *Client) NewSession(ctx context.Context, hostname, origin string) (*Session, error) {
	rawOrigin := strings.TrimSpace(origin)
	if !strings.HasPrefix(rawOrigin, "http://") && !strings.HasPrefix(rawOrigin, "https://") {
		rawOrigin = "https://" + strings.TrimSpace(hostname)
	}
	parsed, err := url.Parse(rawOrigin)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid target origin %q: %w", ErrPermanentSession, rawOrigin, err)
	}
	if parsed.Host == "" {
		return nil, fmt.Errorf("%w: invalid target origin %q: empty host", ErrPermanentSession, rawOrigin)
	}
	host := strings.ToLower(parsed.Hostname())
	addrs, err := c.resolveHost(ctx, host)
	if err != nil {
		return nil, err
	}
	s := &Session{
		client:  c,
		baseURL: parsed,
		apex:    apexDomain(host),
		pinned:  map[string][]netip.Addr{host: addrs},
	}
	s.httpClient = &http.Client{
		Transport:     c.transport,
		Timeout:       c.cfg.RequestTimeout,
		CheckRedirect: s.checkRedirect,
	}
	return s, nil
}

// Close is retained for caller symmetry; idle connections are managed by the shared Client transport.
func (s *Session) Close() {}

// SupportsConcurrentFetch advertises that Session is safe for concurrent HTTP/2 requests.
func (s *Session) SupportsConcurrentFetch() bool { return true }

// NonCDNOriginIP returns the primary pinned IP if it is not a known shared CDN range.
func (s *Session) NonCDNOriginIP() string {
	if s == nil || s.baseURL == nil {
		return ""
	}
	host := strings.ToLower(s.baseURL.Hostname())
	s.mu.RLock()
	addrs := s.pinned[host]
	s.mu.RUnlock()
	if len(addrs) == 0 || s.client.IsCDNAddress(addrs[0]) {
		return ""
	}
	return addrs[0].String()
}

// Fetch executes one GET request against path within the pinned session.
func (s *Session) Fetch(ctx context.Context, reqPath string, expectJSON bool) (evaluate.FetchResponse, error) {
	return s.doRequest(ctx, http.MethodGet, reqPath, nil, expectJSON)
}

// PostJSON executes one JSON POST request against path within the pinned session.
func (s *Session) PostJSON(ctx context.Context, reqPath string, payload []byte) (evaluate.FetchResponse, error) {
	return s.doRequest(ctx, http.MethodPost, reqPath, payload, true)
}

func (s *Session) doRequest(ctx context.Context, method, reqPath string, payload []byte, expectJSON bool) (res evaluate.FetchResponse, retErr error) {
	select {
	case s.client.globalSem <- struct{}{}:
		defer func() { <-s.client.globalSem }()
	case <-ctx.Done():
		return evaluate.FetchResponse{Kind: evaluate.KindNetworkError, Reason: "context_canceled"}, ctx.Err()
	}

	targetURL := *s.baseURL
	if p, q, hasQ := strings.Cut(reqPath, "?"); hasQ {
		targetURL.Path = p
		targetURL.RawQuery = q
	} else {
		targetURL.Path = reqPath
		targetURL.RawQuery = ""
	}

	reqCtx, cancel := context.WithTimeout(ctx, s.client.cfg.RequestTimeout)
	defer cancel()
	reqCtx = context.WithValue(reqCtx, sessionCtxKey{}, s)

	var bodyReader io.Reader
	if len(payload) > 0 {
		bodyReader = bytes.NewReader(payload)
	}
	req, err := http.NewRequestWithContext(reqCtx, method, targetURL.String(), bodyReader)
	if err != nil {
		return evaluate.FetchResponse{Kind: evaluate.KindNetworkError, Reason: "build_request"}, err
	}
	req.Header.Set("User-Agent", proberUserAgent)
	if len(payload) > 0 {
		req.Header.Set("Content-Type", "application/json")
	}
	if expectJSON {
		req.Header.Set("Accept", "application/json, text/plain, */*")
	} else {
		req.Header.Set("Accept", "*/*")
	}

	ipAddr, releaseIP := s.acquirePrimaryIP(reqCtx)
	_ = ipAddr
	defer releaseIP()

	resp, err := s.httpClient.Do(req)
	if err != nil {
		return evaluate.FetchResponse{Kind: evaluate.KindNetworkError, Reason: "http_error"}, err
	}
	defer func() {
		if closeErr := resp.Body.Close(); closeErr != nil && retErr == nil {
			retErr = fmt.Errorf("close response body %s: %w", reqPath, closeErr)
		}
	}()

	headers := filterSafeHeaders(resp.Header)
	ct := resp.Header.Get("Content-Type")
	isCFHeader := strings.EqualFold(strings.TrimSpace(resp.Header.Get("Cf-Mitigated")), "challenge")

	body, truncated, err := readBoundedBody(resp.Body, expectJSON && !isCFHeader)
	if err != nil {
		return evaluate.FetchResponse{StatusCode: resp.StatusCode, Kind: evaluate.KindNetworkError, Reason: "read_body"}, err
	}

	out := evaluate.FetchResponse{
		StatusCode:  resp.StatusCode,
		Kind:        evaluate.KindOK,
		Body:        body,
		Truncated:   truncated,
		ContentType: ct,
		Headers:     headers,
	}

	if isCFHeader || isWAFChallengeBody(resp.StatusCode, body) {
		out.Kind = evaluate.KindWAFChallenge
		out.Reason = "cloudflare_challenge"
		return out, nil
	}
	if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode == http.StatusServiceUnavailable {
		out.Kind = evaluate.KindRateLimited
		out.Reason = fmt.Sprintf("http_%d", resp.StatusCode)
		out.RetryAfter = parseRetryAfter(resp.Header.Get("Retry-After"))
		return out, nil
	}
	return out, nil
}

func (s *Session) acquirePrimaryIP(ctx context.Context) (netip.Addr, func()) {
	host := strings.ToLower(s.baseURL.Hostname())
	s.mu.RLock()
	addrs := s.pinned[host]
	s.mu.RUnlock()
	if len(addrs) == 0 || s.client.IsCDNAddress(addrs[0]) {
		return netip.Addr{}, func() {}
	}
	addr := addrs[0]
	sem := s.client.perIPSemaphore(addr)
	select {
	case sem <- struct{}{}:
		return addr, func() { <-sem }
	case <-ctx.Done():
		return netip.Addr{}, func() {}
	}
}

func (c *Client) perIPSemaphore(addr netip.Addr) chan struct{} {
	h := fnv.New32a()
	b := addr.Unmap().As16()
	_, _ = h.Write(b[:])
	return c.perIPShards[h.Sum32()&(perIPShardCount-1)]
}

func (c *Client) dialPinned(ctx context.Context, network, addr string) (net.Conn, error) {
	sess, _ := ctx.Value(sessionCtxKey{}).(*Session)
	if sess == nil {
		return nil, fmt.Errorf("dial %q: missing pinned probe session", addr)
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("split host port %q: %w", addr, err)
	}
	host = strings.ToLower(host)
	sess.mu.RLock()
	addrs := sess.pinned[host]
	sess.mu.RUnlock()
	if len(addrs) == 0 {
		return nil, fmt.Errorf("host %q not pinned in session", host)
	}
	var lastErr error
	for _, ip := range addrs {
		if !c.cfg.AllowLoopback && !dns.IsPublicUnicast(ip) {
			lastErr = fmt.Errorf("blocked non-public address %s", ip)
			continue
		}
		conn, dialErr := c.dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
		if dialErr == nil {
			return conn, nil
		}
		lastErr = dialErr
	}
	if lastErr == nil {
		lastErr = errors.New("no pinned addresses available")
	}
	return nil, lastErr
}

func (s *Session) checkRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= 5 {
		return errors.New("stopped after 5 redirects")
	}
	nextHost := strings.ToLower(req.URL.Hostname())
	if apexDomain(nextHost) != s.apex {
		return fmt.Errorf("blocked cross-apex redirect to %s", nextHost)
	}
	s.mu.RLock()
	_, alreadyPinned := s.pinned[nextHost]
	s.mu.RUnlock()
	if alreadyPinned {
		return nil
	}
	addrs, err := s.client.resolveHost(req.Context(), nextHost)
	if err != nil {
		return fmt.Errorf("resolve redirect host %s: %w", nextHost, err)
	}
	s.mu.Lock()
	s.pinned[nextHost] = addrs
	s.mu.Unlock()
	return nil
}

func (c *Client) resolveHost(ctx context.Context, host string) ([]netip.Addr, error) {
	if ip, err := netip.ParseAddr(host); err == nil {
		ip = ip.Unmap()
		if !c.cfg.AllowLoopback && !dns.IsPublicUnicast(ip) {
			return nil, fmt.Errorf("%w: non-public IP literal %s", ErrPermanentSession, ip)
		}
		return []netip.Addr{ip}, nil
	}
	if c.cfg.AllowLoopback && (host == "localhost" || strings.HasSuffix(host, ".localtest")) {
		return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
	}
	addrs, err := c.dnsProber.ProbeAddresses(ctx, host)
	if err != nil {
		return nil, fmt.Errorf("resolve %s: %w", host, err)
	}
	valid := make([]netip.Addr, 0, len(addrs))
	for _, a := range addrs {
		if c.cfg.AllowLoopback || dns.IsPublicUnicast(a) {
			valid = append(valid, a.Unmap())
		}
	}
	if len(valid) == 0 {
		return nil, fmt.Errorf("%w: no public addresses for %s", ErrPermanentSession, host)
	}
	return valid, nil
}

func readBoundedBody(r io.Reader, allowFastTruncate bool) ([]byte, bool, error) {
	if allowFastTruncate {
		head := make([]byte, fastTruncateLimit)
		n, err := io.ReadFull(r, head)
		if err == io.EOF || errors.Is(err, io.ErrUnexpectedEOF) {
			return head[:n], false, nil
		}
		if err != nil {
			return nil, false, err
		}
		trimmed := bytes.TrimSpace(head)
		if len(trimmed) > 0 && trimmed[0] != '{' && !isWAFChallengeBody(200, head) {
			return head, true, nil
		}
		rest, err := io.ReadAll(io.LimitReader(r, maxBodyLimit-fastTruncateLimit+1))
		if err != nil {
			return nil, false, err
		}
		combined := append(head, rest...)
		if len(combined) > maxBodyLimit {
			return combined[:maxBodyLimit], true, nil
		}
		return combined, false, nil
	}

	data, err := io.ReadAll(io.LimitReader(r, maxBodyLimit+1))
	if err != nil {
		return nil, false, err
	}
	if len(data) > maxBodyLimit {
		return data[:maxBodyLimit], true, nil
	}
	return data, false, nil
}

func isWAFChallengeBody(statusCode int, body []byte) bool {
	if statusCode != 403 && statusCode != 503 && statusCode != 429 {
		return false
	}
	sample := body
	if len(sample) > 8192 {
		sample = sample[:8192]
	}
	lower := strings.ToLower(string(sample))
	markers := []string{
		"__cf_chl_",
		"cdn-cgi/challenge-platform",
		"just a moment...",
		"cf-browser-verification",
		"attention required! | cloudflare",
	}
	for _, m := range markers {
		if strings.Contains(lower, m) {
			return true
		}
	}
	return false
}

func filterSafeHeaders(h http.Header) map[string]string {
	allow := []string{"Content-Type", "Server", "Cf-Mitigated", "Cf-Ray", "Retry-After", "Location"}
	out := make(map[string]string, len(allow))
	for _, key := range allow {
		if val := strings.TrimSpace(h.Get(key)); val != "" {
			out[key] = val
		}
	}
	return out
}

func parseRetryAfter(raw string) time.Duration {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 0
	}
	if secs, err := strconv.Atoi(raw); err == nil && secs > 0 {
		if secs > 60 {
			secs = 60
		}
		return time.Duration(secs) * time.Second
	}
	return 0
}

func apexDomain(hostname string) string {
	h := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(hostname)), ".")
	if eTLD, err := publicsuffix.EffectiveTLDPlusOne(h); err == nil && eTLD != "" {
		return eTLD
	}
	return h
}

func defaultCDNPrefixesSplit() (v4, v6 []netip.Prefix) {
	for _, p := range defaultCDNPrefixes() {
		if p.Addr().Is4() {
			v4 = append(v4, p)
		} else {
			v6 = append(v6, p)
		}
	}
	return v4, v6
}

func defaultCDNPrefixes() []netip.Prefix {
	// Representative Cloudflare, Fastly, and AWS CloudFront edge CIDRs.
	cidrs := []string{
		// Cloudflare IPv4 & IPv6
		"173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
		"141.101.64.0/18", "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20",
		"197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
		"104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
		"2400:cb00::/32", "2606:4700::/32", "2803:f800::/32", "2405:b500::/32",
		"2405:8100::/32", "2a06:98c0::/29", "2c0f:f248::/32",
		// Fastly IPv4 & IPv6
		"23.235.32.0/20", "43.249.72.0/22", "103.244.50.0/24", "103.245.222.0/23",
		"103.245.224.0/24", "104.156.80.0/20", "140.248.64.0/18", "140.248.128.0/17",
		"146.75.0.0/17", "151.101.0.0/16", "157.52.64.0/18", "167.82.0.0/17",
		"167.82.128.0/20", "167.82.160.0/20", "167.82.224.0/20", "172.111.64.0/18",
		"185.31.16.0/22", "199.27.72.0/21", "199.232.0.0/16",
		"2a04:4e40::/32", "2a04:4e42::/32",
		// AWS CloudFront core IPv4
		"13.32.0.0/15", "13.35.0.0/16", "13.224.0.0/14", "13.249.0.0/16",
		"18.64.0.0/14", "18.154.0.0/15", "18.160.0.0/15", "18.164.0.0/15",
		"52.84.0.0/15", "54.182.0.0/16", "54.192.0.0/16", "54.230.0.0/16",
		"64.252.64.0/18", "65.8.0.0/16", "65.9.0.0/17", "99.84.0.0/16",
		"99.86.0.0/16", "108.156.0.0/14", "130.176.0.0/16", "143.204.0.0/16",
		"144.220.0.0/16", "205.251.192.0/19",
		// Shared hosting / edge platforms (GitHub Pages, Vercel, Netlify, Shopify, Google Front End)
		"185.199.108.0/22", "76.76.21.0/24", "75.2.60.0/24", "99.83.190.0/24",
		"23.227.38.0/24", "142.250.0.0/15", "172.217.0.0/16", "216.58.192.0/19",
	}
	prefixes := make([]netip.Prefix, 0, len(cidrs))
	for _, raw := range cidrs {
		if p, err := netip.ParsePrefix(raw); err == nil {
			prefixes = append(prefixes, p)
		}
	}
	return prefixes
}
