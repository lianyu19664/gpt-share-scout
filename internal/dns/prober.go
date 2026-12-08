// Package dns provides a bounded, public-address DNS prober.
package dns

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	mdns "github.com/miekg/dns"
	"golang.org/x/net/publicsuffix"
)

const (
	defaultTimeout     = 2 * time.Second
	defaultConcurrency = 1024
	defaultCacheTTL    = 60 * time.Second
	maxCacheEntries    = 65536
	maxDeadApexEntries = 131072
)

var (
	ErrNXDomain        = errors.New("dns name does not exist")
	ErrDeadApex        = errors.New("dns apex is known dead")
	ErrNoPublicAddress = errors.New("no public unicast address")
)

var (
	reservedIPv4Prefixes = []netip.Prefix{
		netip.MustParsePrefix("100.64.0.0/10"),
		netip.MustParsePrefix("169.254.0.0/16"),
		netip.MustParsePrefix("192.0.2.0/24"),
		netip.MustParsePrefix("198.51.100.0/24"),
		netip.MustParsePrefix("203.0.113.0/24"),
		netip.MustParsePrefix("224.0.0.0/4"),
		netip.MustParsePrefix("240.0.0.0/4"),
	}
	reservedIPv6Prefixes = []netip.Prefix{
		netip.MustParsePrefix("fc00::/7"),
		netip.MustParsePrefix("2001:db8::/32"),
	}
)

var DefaultServers = []string{
	"1.1.1.1:53", "1.0.0.1:53",
	"8.8.8.8:53", "8.8.4.4:53",
	"9.9.9.9:53", "149.112.112.112:53",
	"208.67.222.222:53", "208.67.220.220:53",
}

// IsPermanentError reports whether err represents a deterministic DNS failure
// (NXDOMAIN, dead apex, or no public unicast address) that should not be retried.
func IsPermanentError(err error) bool {
	return errors.Is(err, ErrNXDomain) || errors.Is(err, ErrDeadApex) || errors.Is(err, ErrNoPublicAddress)
}

type Config struct {
	Servers     []string
	Timeout     time.Duration
	Concurrency int
	DNSServers  []string
	SkipAAAA    bool
	CacheTTL    time.Duration
}

func DefaultConfig() Config {
	servers := splitServers(os.Getenv("DNS_SERVERS"))
	if len(servers) == 0 {
		servers = splitServers(os.Getenv("DNS_UPSTREAMS"))
	}
	if len(servers) == 0 {
		servers = append([]string(nil), DefaultServers...)
	}
	return Config{Servers: servers, Timeout: defaultTimeout, Concurrency: defaultConcurrency, CacheTTL: defaultCacheTTL}
}

func NewProber(config Config) (*Prober, error) {
	if len(config.Servers) == 0 && len(config.DNSServers) > 0 {
		config.Servers = config.DNSServers
	}
	if len(config.Servers) == 0 {
		config.Servers = DefaultConfig().Servers
	}
	if config.Timeout <= 0 {
		config.Timeout = defaultTimeout
	}
	if config.Concurrency <= 0 {
		config.Concurrency = defaultConcurrency
	}
	if config.CacheTTL < 0 {
		config.CacheTTL = 0
	} else if config.CacheTTL == 0 {
		config.CacheTTL = defaultCacheTTL
	}
	servers := make([]string, 0, len(config.Servers))
	for _, server := range config.Servers {
		normalized, err := normalizeServer(server)
		if err != nil {
			return nil, fmt.Errorf("normalize DNS server %q: %w", server, err)
		}
		servers = append(servers, normalized)
	}
	if len(servers) == 0 {
		return nil, errors.New("at least one DNS server is required")
	}
	return &Prober{
		servers:     servers,
		timeout:     config.Timeout,
		concurrency: config.Concurrency,
		skipAAAA:    config.SkipAAAA,
		cacheTTL:    config.CacheTTL,
		dnsClient:   &mdns.Client{Net: "udp", Timeout: config.Timeout, Dialer: &net.Dialer{Timeout: config.Timeout}},
		deadApex:    make(map[string]struct{}),
		cache:       make(map[string]dnsCacheEntry),
	}, nil
}

// Probe resolves every hostname with a newly configured resolver pool.
func Probe(ctx context.Context, config Config, hostnames []string) ([]ProbeResult, error) {
	prober, err := NewProber(config)
	if err != nil {
		return nil, fmt.Errorf("create DNS prober: %w", err)
	}
	return prober.ProbeAll(ctx, hostnames)
}

type dnsCacheEntry struct {
	addrs     []netip.Addr
	expiresAt time.Time
}

type Prober struct {
	servers     []string
	timeout     time.Duration
	concurrency int
	skipAAAA    bool
	cacheTTL    time.Duration
	dnsClient   *mdns.Client
	next        atomic.Uint64
	deadMu      sync.RWMutex
	deadApex    map[string]struct{}
	cacheMu     sync.RWMutex
	cache       map[string]dnsCacheEntry
	statTotal   atomic.Uint64
	statLive    atomic.Uint64
	statNX      atomic.Uint64
	statRetries atomic.Uint64
}

// Stats captures cumulative DNS probing telemetry.
type Stats struct {
	Total    uint64
	Live     uint64
	NXDomain uint64
	Retries  uint64
}

// Stats returns a snapshot of cumulative DNS probing counters.
func (p *Prober) Stats() Stats {
	return Stats{
		Total:    p.statTotal.Load(),
		Live:     p.statLive.Load(),
		NXDomain: p.statNX.Load(),
		Retries:  p.statRetries.Load(),
	}
}

type ProbeResult struct {
	Hostname  string
	Apex      string
	Addresses []netip.Addr
	Err       error
	NXDomain  bool
	DeadApex  bool
}

func (p *Prober) Probe(ctx context.Context, hostname string) (ProbeResult, error) {
	if ctx == nil {
		return ProbeResult{}, errors.New("probe DNS: nil context")
	}
	host := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(hostname)), ".")
	if host == "" {
		return ProbeResult{}, errors.New("probe DNS: empty hostname")
	}
	if strings.ContainsAny(host, " \t\r\n") {
		return ProbeResult{}, fmt.Errorf("probe DNS %q: hostname contains whitespace", hostname)
	}
	apex := apexFor(host)
	result := ProbeResult{Hostname: host, Apex: apex}
	if p.isDead(apex) {
		result.DeadApex = true
		result.Err = fmt.Errorf("probe %s: %w", host, ErrDeadApex)
		return result, result.Err
	}
	if cached, ok := p.getCached(host); ok {
		result.Addresses = cached
		p.statTotal.Add(1)
		p.statLive.Add(1)
		return result, nil
	}

	p.statTotal.Add(1)
	aRecords, err := p.exchange(ctx, host, mdns.TypeA)
	if err != nil {
		if errors.Is(err, ErrNXDomain) {
			if host == apex {
				p.markDead(apex)
			}
			result.NXDomain = true
			p.statNX.Add(1)
		}
		result.Err = err
		return result, err
	}
	result.Addresses = append(result.Addresses, publicAddresses(aRecords, mdns.TypeA)...)
	if len(result.Addresses) > 0 {
		p.putCached(host, result.Addresses)
		p.statLive.Add(1)
		return result, nil
	}
	if p.skipAAAA {
		result.Err = fmt.Errorf("probe %s: %w", host, ErrNoPublicAddress)
		return result, result.Err
	}

	aaaaRecords, err := p.exchange(ctx, host, mdns.TypeAAAA)
	if err != nil {
		if errors.Is(err, ErrNXDomain) {
			if host == apex {
				p.markDead(apex)
			}
			result.NXDomain = true
		}
		result.Err = err
		return result, err
	}
	result.Addresses = append(result.Addresses, publicAddresses(aaaaRecords, mdns.TypeAAAA)...)
	if len(result.Addresses) == 0 {
		result.Err = fmt.Errorf("probe %s: %w", host, ErrNoPublicAddress)
		return result, result.Err
	}
	p.putCached(host, result.Addresses)
	p.statLive.Add(1)
	return result, nil
}

func (p *Prober) ProbeHost(ctx context.Context, hostname string) (ProbeResult, error) {
	return p.Probe(ctx, hostname)
}

func (p *Prober) ProbeAddresses(ctx context.Context, hostname string) ([]netip.Addr, error) {
	result, err := p.Probe(ctx, hostname)
	return result.Addresses, err
}

func (p *Prober) ProbeAll(ctx context.Context, hostnames []string) ([]ProbeResult, error) {
	if ctx == nil {
		return nil, errors.New("probe DNS batch: nil context")
	}
	results := make([]ProbeResult, len(hostnames))
	jobs := make(chan int)
	workerCount := p.concurrency
	if workerCount > len(hostnames) {
		workerCount = len(hostnames)
	}
	if workerCount == 0 {
		return results, nil
	}
	var workers sync.WaitGroup
	workers.Add(workerCount)
	for i := 0; i < workerCount; i++ {
		go func() {
			defer workers.Done()
			for index := range jobs {
				result, err := p.Probe(ctx, hostnames[index])
				result.Err = err
				results[index] = result
			}
		}()
	}
	for index := range hostnames {
		select {
		case jobs <- index:
		case <-ctx.Done():
			close(jobs)
			workers.Wait()
			return nil, fmt.Errorf("probe DNS batch: %w", ctx.Err())
		}
	}
	close(jobs)
	workers.Wait()
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("probe DNS batch: %w", err)
	}
	return results, nil
}

func (p *Prober) exchange(ctx context.Context, hostname string, qtype uint16) (*mdns.Msg, error) {
	startIdx := p.next.Add(1)
	maxTries := len(p.servers)
	if maxTries > 3 {
		maxTries = 3
	}
	var lastErr error
	for attempt := 0; attempt < maxTries; attempt++ {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if attempt > 0 {
			p.statRetries.Add(1)
		}
		server := p.servers[(startIdx+uint64(attempt))%uint64(len(p.servers))]
		queryContext, cancel := context.WithTimeout(ctx, p.timeout)
		request := new(mdns.Msg)
		request.SetQuestion(mdns.Fqdn(hostname), qtype)
		response, elapsed, err := p.dnsClient.ExchangeContext(queryContext, request, server)
		cancel()
		if err != nil {
			lastErr = fmt.Errorf("DNS %s query for %s via %s after %s: %w", mdns.TypeToString[qtype], hostname, server, elapsed, err)
			continue
		}
		if response == nil {
			lastErr = fmt.Errorf("DNS %s query for %s via %s: empty response", mdns.TypeToString[qtype], hostname, server)
			continue
		}
		if response.Rcode == mdns.RcodeNameError {
			return response, fmt.Errorf("DNS %s query for %s via %s: %w", mdns.TypeToString[qtype], hostname, server, ErrNXDomain)
		}
		if response.Rcode == mdns.RcodeSuccess {
			return response, nil
		}
		code := mdns.RcodeToString[response.Rcode]
		if code == "" {
			code = strconv.Itoa(response.Rcode)
		}
		lastErr = fmt.Errorf("DNS %s query for %s via %s returned %s", mdns.TypeToString[qtype], hostname, server, code)
		// Fail over to another upstream on SERVFAIL / REFUSED / NOTIMP.
		if response.Rcode != mdns.RcodeServerFailure && response.Rcode != mdns.RcodeRefused {
			return nil, lastErr
		}
	}
	return nil, lastErr
}

func publicAddresses(response *mdns.Msg, qtype uint16) []netip.Addr {
	addresses := make([]netip.Addr, 0, len(response.Answer))
	for _, answer := range response.Answer {
		var candidate netip.Addr
		var parsed bool
		switch record := answer.(type) {
		case *mdns.A:
			if qtype == mdns.TypeA {
				candidate, parsed = netip.AddrFromSlice(record.A)
			}
		case *mdns.AAAA:
			if qtype == mdns.TypeAAAA {
				candidate, parsed = netip.AddrFromSlice(record.AAAA)
			}
		default:
			continue
		}
		if parsed && candidate.IsValid() && IsPublicUnicast(candidate) {
			addresses = append(addresses, candidate)
		}
	}
	return addresses
}

func IsPublicUnicast(address netip.Addr) bool {
	if !address.IsValid() || !address.IsGlobalUnicast() || address.IsPrivate() || address.IsLoopback() || address.IsUnspecified() || address.IsMulticast() || address.IsLinkLocalUnicast() {
		return false
	}
	if address.Is4() {
		for _, prefix := range reservedIPv4Prefixes {
			if prefix.Contains(address) {
				return false
			}
		}
		return true
	}
	for _, prefix := range reservedIPv6Prefixes {
		if prefix.Contains(address) {
			return false
		}
	}
	return true
}

// ValidatePublicAddress returns a descriptive error for an address rejected by IsPublicUnicast.
func ValidatePublicAddress(address netip.Addr) error {
	if !address.IsValid() {
		return errors.New("address is invalid")
	}
	if !IsPublicUnicast(address) {
		return fmt.Errorf("address %s is not a public unicast address", address)
	}
	return nil
}

func (p *Prober) isDead(apex string) bool {
	p.deadMu.RLock()
	_, found := p.deadApex[apex]
	p.deadMu.RUnlock()
	return found
}

func (p *Prober) markDead(apex string) {
	p.deadMu.Lock()
	if len(p.deadApex) >= maxDeadApexEntries {
		clear(p.deadApex)
	}
	p.deadApex[apex] = struct{}{}
	p.deadMu.Unlock()
}

func (p *Prober) getCached(host string) ([]netip.Addr, bool) {
	if p.cacheTTL <= 0 {
		return nil, false
	}
	now := time.Now()
	p.cacheMu.RLock()
	entry, ok := p.cache[host]
	p.cacheMu.RUnlock()
	if !ok || now.After(entry.expiresAt) {
		return nil, false
	}
	out := make([]netip.Addr, len(entry.addrs))
	copy(out, entry.addrs)
	return out, true
}

func (p *Prober) putCached(host string, addrs []netip.Addr) {
	if p.cacheTTL <= 0 || len(addrs) == 0 {
		return
	}
	copied := make([]netip.Addr, len(addrs))
	copy(copied, addrs)
	p.cacheMu.Lock()
	if len(p.cache) >= maxCacheEntries {
		clear(p.cache)
	}
	p.cache[host] = dnsCacheEntry{
		addrs:     copied,
		expiresAt: time.Now().Add(p.cacheTTL),
	}
	p.cacheMu.Unlock()
}

func apexFor(hostname string) string {
	apex, err := publicsuffix.EffectiveTLDPlusOne(hostname)
	if err == nil {
		return apex
	}
	labels := strings.Split(hostname, ".")
	if len(labels) < 2 {
		return hostname
	}
	return strings.Join(labels[len(labels)-2:], ".")
}

func normalizeServer(server string) (string, error) {
	server = strings.TrimSpace(server)
	if server == "" {
		return "", errors.New("empty server")
	}
	if host, port, err := net.SplitHostPort(server); err == nil {
		if host == "" || port == "" {
			return "", errors.New("server must contain a host and port")
		}
		if _, err := strconv.Atoi(port); err != nil {
			return "", fmt.Errorf("invalid port %q: %w", port, err)
		}
		return net.JoinHostPort(host, port), nil
	}
	if strings.Count(server, ":") > 1 {
		return net.JoinHostPort(server, "53"), nil
	}
	return net.JoinHostPort(server, "53"), nil
}

func splitServers(value string) []string {
	parts := strings.FieldsFunc(value, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' || r == '\n' })
	servers := make([]string, 0, len(parts))
	for _, part := range parts {
		if strings.TrimSpace(part) != "" {
			servers = append(servers, strings.TrimSpace(part))
		}
	}
	return servers
}
