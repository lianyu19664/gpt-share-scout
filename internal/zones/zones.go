package zones

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"embed"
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
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
	"golang.org/x/net/publicsuffix"
	"gpt-share-scout/internal/zonefilter"
)

// Config controls a bounded or production zone preparation run.
//
//go:embed sql/zones.sql
var sqlTemplates embed.FS

type Config struct {
	CZDSBaseURL     string
	CZDSTokenFile   string
	CZDSToken       string
	CZDSUsername    string
	CZDSPassword    string
	AuthBaseURL     string
	ZoneURLs        []string
	RootZoneURL     string
	PSLURL          string
	MaxZones        int
	MaxLinesPerZone int
	OutParquet      string
	OutFilter       string
	DuckDBPath      string
	HTTPClient      *http.Client
	BearerToken     string
	LogListURL      string
	Now             time.Time
}

// Result contains deduplicated zone metadata and the selected CT shard matrix.
type Result struct {
	Apexes      []string `json:"apexes"`
	CoveredTLDs []string `json:"covered_tlds"`
	Shards      []Shard  `json:"shards"`
	MatrixJSON  []byte   `json:"-"`
}

// Shard is a usable tiled CT log selected from Chrome's log list.
type Shard struct {
	Name          string `json:"name"`
	LogURL        string `json:"log_url"`
	MonitoringURL string `json:"monitoring_url"`
	Provider      string `json:"provider"`
}

// ResolveToken resolves a CZDS bearer token without logging its value.
func ResolveToken(ctx context.Context, token, tokenFile, username, password, baseURL string, client *http.Client) (value string, retErr error) {
	if value := strings.TrimSpace(token); value != "" {
		return value, nil
	}
	if value := strings.TrimSpace(os.Getenv("CZDS_TOKEN")); value != "" {
		return value, nil
	}
	if tokenFile == "" {
		tokenFile = os.Getenv("CZDS_TOKEN_FILE")
	}
	if tokenFile != "" {
		if data, err := os.ReadFile(tokenFile); err == nil {
			if value := strings.TrimSpace(string(data)); value != "" {
				return value, nil
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return "", fmt.Errorf("read CZDS token file %q: %w", tokenFile, err)
		}
	} else {
		for _, candidate := range []string{"./czds.token", "./czds.tonke"} {
			data, err := os.ReadFile(candidate)
			if err == nil {
				if value := strings.TrimSpace(string(data)); value != "" {
					return value, nil
				}
				continue
			}
			if !errors.Is(err, os.ErrNotExist) {
				return "", fmt.Errorf("read CZDS token file %q: %w", candidate, err)
			}
		}
	}
	if username == "" {
		username = os.Getenv("CZDS_USERNAME")
	}
	if password == "" {
		password = os.Getenv("CZDS_PASSWORD")
	}
	if username == "" || password == "" {
		return "", fmt.Errorf("CZDS token unavailable from token, file, or credentials")
	}
	if baseURL == "" {
		baseURL = "https://account-api.icann.org"
	}
	if client == nil {
		client = NewHTTPClient()
	}
	payload, err := json.Marshal(map[string]string{"username": username, "password": password})
	if err != nil {
		return "", fmt.Errorf("encode CZDS credentials: %w", err)
	}
	endpoint := strings.TrimRight(baseURL, "/") + "/api/authenticate"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return "", fmt.Errorf("create CZDS authentication request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("authenticate with CZDS: %w", err)
	}
	defer func() {
		if closeErr := resp.Body.Close(); closeErr != nil && retErr == nil {
			retErr = fmt.Errorf("close CZDS authentication response: %w", closeErr)
		}
	}()
	if resp.StatusCode/100 != 2 {
		return "", fmt.Errorf("CZDS authentication returned HTTP %s", resp.Status)
	}
	var result struct {
		Token            string `json:"token"`
		JWT              string `json:"jwt"`
		AccessToken      string `json:"access_token"`
		AccessTokenCamel string `json:"accessToken"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return "", fmt.Errorf("decode CZDS authentication response: %w", err)
	}
	if value := strings.TrimSpace(result.Token); value != "" {
		return value, nil
	}
	if value := strings.TrimSpace(result.JWT); value != "" {
		return value, nil
	}
	if value := strings.TrimSpace(result.AccessToken); value != "" {
		return value, nil
	}
	if value := strings.TrimSpace(result.AccessTokenCamel); value != "" {
		return value, nil
	}
	return "", fmt.Errorf("CZDS authentication response did not contain a token")
}

// NewHTTPClient creates a client with explicit connection and response timeouts.
func NewHTTPClient() *http.Client {
	dialer := &net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}
	transport := &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		DialContext:           dialer.DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          32,
		IdleConnTimeout:       30 * time.Second,
		TLSHandshakeTimeout:   15 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}
	return &http.Client{Transport: transport, Timeout: 0}
}

// Prepare streams all configured sources and writes a DuckDB-compressed parquet file.
func Prepare(ctx context.Context, cfg Config) (result Result, retErr error) {
	if cfg.OutParquet == "" {
		cfg.OutParquet = "zones.parquet"
	}
	if cfg.CZDSBaseURL == "" {
		cfg.CZDSBaseURL = "https://czds-api.icann.org"
	}
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = NewHTTPClient()
	}
	if cfg.Now.IsZero() {
		cfg.Now = time.Now().UTC()
	}
	sources := append([]string(nil), cfg.ZoneURLs...)
	if len(sources) == 0 && hasCZDSCredentials(cfg) {
		authBaseURL := cfg.AuthBaseURL
		if authBaseURL == "" {
			authBaseURL = "https://account-api.icann.org"
		}
		token, err := ResolveToken(ctx, cfg.CZDSToken, cfg.CZDSTokenFile, cfg.CZDSUsername, cfg.CZDSPassword, authBaseURL, cfg.HTTPClient)
		if err != nil {
			return Result{}, fmt.Errorf("resolve CZDS token: %w", err)
		}
		cfg.BearerToken = token
		links, err := FetchCZDSLinks(ctx, cfg.HTTPClient, cfg.CZDSBaseURL, token)
		if err != nil {
			return Result{}, fmt.Errorf("fetch CZDS links: %w", err)
		}
		sources = append(sources, links...)
	}
	if cfg.RootZoneURL != "" {
		sources = append(sources, cfg.RootZoneURL)
	}
	if cfg.PSLURL != "" {
		sources = append(sources, cfg.PSLURL)
	}
	if cfg.MaxZones > 0 && len(sources) > cfg.MaxZones {
		sources = sources[:cfg.MaxZones]
	}
	collector, err := newCollector(cfg.MaxZones > 0 || cfg.MaxLinesPerZone > 0)
	if err != nil {
		return Result{}, err
	}
	defer func() {
		if closeErr := collector.close(); closeErr != nil {
			retErr = errors.Join(retErr, closeErr)
		}
		if removeErr := collector.remove(); removeErr != nil {
			retErr = errors.Join(retErr, removeErr)
		}
	}()
	for _, source := range sources {
		if err := streamZone(ctx, cfg.HTTPClient, cfg.BearerToken, source, cfg.MaxLinesPerZone, collector); err != nil {
			return Result{}, fmt.Errorf("stream zone %q: %w", source, err)
		}
	}
	if err := collector.close(); err != nil {
		return Result{}, err
	}
	if err := exportParquet(ctx, cfg.DuckDBPath, cfg.OutParquet, collector.path); err != nil {
		return Result{}, fmt.Errorf("write zones parquet: %w", err)
	}
	result = Result{CoveredTLDs: collector.coveredTLDs()}
	if strings.TrimSpace(cfg.OutFilter) != "" {
		if err := exportZoneFilter(ctx, cfg.DuckDBPath, cfg.OutParquet, cfg.OutFilter, result.CoveredTLDs); err != nil {
			return Result{}, fmt.Errorf("write zones filter: %w", err)
		}
	}
	if collector.collectApexes {
		result.Apexes, err = readParquetApexes(ctx, cfg.DuckDBPath, cfg.OutParquet)
		if err != nil {
			return Result{}, err
		}
	}
	if cfg.LogListURL != "" {
		shards, err := FetchShards(ctx, cfg.HTTPClient, cfg.LogListURL, cfg.Now)
		if err != nil {
			return Result{}, fmt.Errorf("fetch CT shards: %w", err)
		}
		result.Shards = shards
		result.MatrixJSON, err = json.Marshal(shards)
		if err != nil {
			return Result{}, fmt.Errorf("encode shard matrix: %w", err)
		}
	}
	return result, nil
}

func hasCZDSCredentials(cfg Config) bool {
	if strings.TrimSpace(cfg.CZDSToken) != "" || strings.TrimSpace(cfg.CZDSTokenFile) != "" ||
		strings.TrimSpace(cfg.CZDSUsername) != "" || strings.TrimSpace(cfg.CZDSPassword) != "" ||
		strings.TrimSpace(os.Getenv("CZDS_TOKEN")) != "" || strings.TrimSpace(os.Getenv("CZDS_USERNAME")) != "" ||
		strings.TrimSpace(os.Getenv("CZDS_PASSWORD")) != "" {
		return true
	}
	if tokenFile := strings.TrimSpace(os.Getenv("CZDS_TOKEN_FILE")); tokenFile != "" {
		_, err := os.Stat(tokenFile)
		return err == nil
	}
	for _, candidate := range []string{"./czds.token", "./czds.tonke"} {
		if _, err := os.Stat(candidate); err == nil {
			return true
		}
	}
	return false
}

// FetchCZDSLinks fetches authorized zone URLs via GET and never HEAD.
func FetchCZDSLinks(ctx context.Context, client *http.Client, baseURL, token string) (links []string, retErr error) {
	if client == nil {
		client = NewHTTPClient()
	}
	endpoint := strings.TrimRight(baseURL, "/") + "/czds/downloads/links"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, fmt.Errorf("create CZDS links request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(token))
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch CZDS download links: %w", err)
	}
	defer func() {
		if closeErr := resp.Body.Close(); closeErr != nil && retErr == nil {
			retErr = fmt.Errorf("close CZDS links response: %w", closeErr)
		}
	}()
	if resp.StatusCode/100 != 2 {
		return nil, fmt.Errorf("CZDS links returned HTTP %s", resp.Status)
	}
	var raw json.RawMessage
	if err := json.NewDecoder(resp.Body).Decode(&raw); err != nil {
		return nil, fmt.Errorf("decode CZDS links JSON: %w", err)
	}
	if err := json.Unmarshal(raw, &links); err == nil {
		return links, nil
	}
	var envelope struct {
		Links []json.RawMessage `json:"links"`
	}
	if err := json.Unmarshal(raw, &envelope); err != nil {
		return nil, fmt.Errorf("decode CZDS links JSON envelope: %w", err)
	}
	if envelope.Links == nil {
		return nil, fmt.Errorf("decode CZDS links JSON: links field missing")
	}
	for _, item := range envelope.Links {
		var link string
		if err := json.Unmarshal(item, &link); err == nil {
			links = append(links, link)
			continue
		}
		var object struct {
			URL         string `json:"url"`
			DownloadURL string `json:"download_url"`
		}
		if err := json.Unmarshal(item, &object); err != nil {
			return nil, fmt.Errorf("decode CZDS link item: %w", err)
		}
		link = object.URL
		if link == "" {
			link = object.DownloadURL
		}
		if link != "" {
			links = append(links, link)
		}
	}
	return links, nil
}

type zoneCollector struct {
	mu            sync.Mutex
	file          *os.File
	writer        *csv.Writer
	path          string
	covered       map[string]struct{}
	collectApexes bool
	closed        bool
	zoneTLD       string
}

func newCollector(collectApexes bool) (*zoneCollector, error) {
	file, err := os.CreateTemp(os.TempDir(), "gpt-share-scout-zones-*.csv")
	if err != nil {
		return nil, fmt.Errorf("create temporary zone records file: %w", err)
	}
	writer := csv.NewWriter(file)
	if err := writer.Write([]string{"apex", "ns_host", "covered_tld", "zone_tld"}); err != nil {
		closeErr := file.Close()
		removeErr := os.Remove(file.Name())
		return nil, errors.Join(fmt.Errorf("write temporary zone records header: %w", err), closeErr, removeErr)
	}
	writer.Flush()
	if err := writer.Error(); err != nil {
		closeErr := file.Close()
		removeErr := os.Remove(file.Name())
		return nil, errors.Join(fmt.Errorf("flush temporary zone records header: %w", err), closeErr, removeErr)
	}
	collector := &zoneCollector{
		file:          file,
		writer:        writer,
		path:          file.Name(),
		covered:       make(map[string]struct{}),
		collectApexes: collectApexes,
	}
	return collector, nil
}

func (c *zoneCollector) add(domain, recordType string, values []string) error {
	domain = normalizeDomain(domain)
	if domain == "" || strings.Contains(domain, "xn--") {
		return nil
	}
	apex, err := publicsuffix.EffectiveTLDPlusOne(domain)
	if err != nil {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(values) == 0 || !strings.EqualFold(recordType, "NS") {
		if err := c.writer.Write([]string{apex, "", "", c.zoneTLD}); err != nil {
			return fmt.Errorf("write zone record: %w", err)
		}
		return nil
	}
	for _, value := range values {
		value = normalizeDomain(value)
		if value == "" {
			continue
		}
		if err := c.writer.Write([]string{apex, value, "", c.zoneTLD}); err != nil {
			return fmt.Errorf("write zone NS record: %w", err)
		}
	}
	return nil
}

func (c *zoneCollector) beginZone(zone string) {
	c.mu.Lock()
	c.zoneTLD = zoneCoverageTLD(zone)
	c.mu.Unlock()
}

func zoneCoverageTLD(zone string) string {
	zone = normalizeDomain(zone)
	if zone == "" {
		return ""
	}
	if suffix, ok := publicsuffix.PublicSuffix(zone); ok {
		return normalizeDomain(suffix)
	}
	return ""
}

func (c *zoneCollector) markCovered(tld string) error {
	tld = normalizeDomain(tld)
	if tld == "" || strings.Contains(tld, "xn--") {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.writer.Write([]string{"", "", tld, tld}); err != nil {
		return fmt.Errorf("write covered TLD %q: %w", tld, err)
	}
	c.covered[tld] = struct{}{}
	return nil
}

func (c *zoneCollector) coveredTLDs() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]string, 0, len(c.covered))
	for value := range c.covered {
		out = append(out, value)
	}
	sort.Strings(out)
	return out
}

func (c *zoneCollector) close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil
	}
	c.closed = true
	c.writer.Flush()
	if err := c.writer.Error(); err != nil {
		if closeErr := c.file.Close(); closeErr != nil {
			return fmt.Errorf("flush temporary zone records: %v, close temporary zone records: %w", err, closeErr)
		}
		return fmt.Errorf("flush temporary zone records: %w", err)
	}
	if err := c.file.Close(); err != nil {
		return fmt.Errorf("close temporary zone records: %w", err)
	}
	return nil
}

func (c *zoneCollector) remove() error {
	if err := os.Remove(c.path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove temporary zone records: %w", err)
	}
	return nil
}

func normalizeDomain(value string) string {
	value = strings.TrimSpace(strings.TrimSuffix(strings.ToLower(value), "."))
	return strings.Trim(value, "\"")
}

func streamZone(ctx context.Context, client *http.Client, bearerToken, source string, maxLines int, collector *zoneCollector) (retErr error) {
	if strings.HasPrefix(strings.ToLower(source), "axfr://") {
		return streamAXFR(ctx, source, maxLines, collector)
	}
	collector.beginZone(zoneNameFromURL(source))
	if client == nil {
		client = NewHTTPClient()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, source, nil)
	if err != nil {
		return fmt.Errorf("create zone request: %w", err)
	}
	if strings.TrimSpace(bearerToken) != "" {
		req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(bearerToken))
	}
	requestClient := *client
	originalRedirect := requestClient.CheckRedirect
	requestClient.CheckRedirect = func(redirectRequest *http.Request, previous []*http.Request) error {
		if strings.TrimSpace(bearerToken) != "" {
			redirectRequest.Header.Set("Authorization", "Bearer "+strings.TrimSpace(bearerToken))
		}
		if originalRedirect != nil {
			return originalRedirect(redirectRequest, previous)
		}
		return nil
	}
	resp, err := requestClient.Do(req)
	if err != nil {
		return fmt.Errorf("download zone: %w", err)
	}
	defer func() {
		if closeErr := resp.Body.Close(); closeErr != nil && retErr == nil {
			retErr = fmt.Errorf("close zone response: %w", closeErr)
		}
	}()
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("zone download returned HTTP %s", resp.Status)
	}
	var reader io.Reader = resp.Body
	if strings.Contains(strings.ToLower(resp.Header.Get("Content-Encoding")), "gzip") || strings.Contains(strings.ToLower(resp.Header.Get("Content-Type")), "gzip") || strings.HasSuffix(strings.ToLower(req.URL.Path), ".gz") {
		gz, err := gzip.NewReader(resp.Body)
		if err != nil {
			return fmt.Errorf("open zone gzip stream: %w", err)
		}
		defer func() {
			if closeErr := gz.Close(); closeErr != nil && retErr == nil {
				retErr = fmt.Errorf("close zone gzip stream: %w", closeErr)
			}
		}()
		reader = gz
	}
	return parseZoneLines(ctx, reader, maxLines, collector, zoneNameFromURL(source))
}

func streamAXFR(ctx context.Context, source string, maxLines int, collector *zoneCollector) error {
	u, err := url.Parse(source)
	if err != nil {
		return fmt.Errorf("parse AXFR URL: %w", err)
	}
	zone := strings.TrimPrefix(u.Path, "/")
	if zone == "" {
		return fmt.Errorf("AXFR URL has no zone name")
	}
	server := u.Host
	if server == "" {
		server = u.Opaque
	}
	if !strings.Contains(server, ":") {
		server += ":53"
	}
	collector.beginZone(zone)
	transfer := &dns.Transfer{DialTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 10 * time.Second}
	msg := new(dns.Msg)
	msg.SetQuestion(dns.Fqdn(zone), dns.TypeAXFR)
	resultCh := make(chan error, 1)
	go func() {
		in, err := transfer.In(msg, server)
		if err != nil {
			resultCh <- fmt.Errorf("AXFR transfer: %w", err)
			return
		}
		count := 0
		for envelope := range in {
			if envelope.Error != nil {
				resultCh <- fmt.Errorf("AXFR envelope: %w", envelope.Error)
				return
			}
			for _, rr := range envelope.RR {
				parts := strings.Fields(rr.String())
				if len(parts) < 4 {
					continue
				}
				typeIndex := -1
				for i, part := range parts {
					if strings.EqualFold(part, "A") || strings.EqualFold(part, "AAAA") || strings.EqualFold(part, "NS") || strings.EqualFold(part, "SOA") {
						typeIndex = i
						break
					}
				}
				if typeIndex < 1 {
					continue
				}
				if err := collector.add(parts[0], parts[typeIndex], parts[typeIndex+1:]); err != nil {
					resultCh <- fmt.Errorf("write AXFR record: %w", err)
					return
				}
				count++
				if maxLines > 0 && count >= maxLines {
					resultCh <- nil
					return
				}
			}
		}
		resultCh <- nil
	}()
	select {
	case <-ctx.Done():
		return fmt.Errorf("AXFR canceled: %w", ctx.Err())
	case err := <-resultCh:
		if err == nil {
			if maxLines <= 0 {
				if markErr := collector.markCovered(zoneCoverageTLD(zone)); markErr != nil {
					return fmt.Errorf("record covered TLD: %w", markErr)
				}
			}
		}
		if err != nil {
			return fmt.Errorf("AXFR result: %w", err)
		}
		return nil
	}
}

func parseZoneLines(ctx context.Context, reader io.Reader, maxLines int, collector *zoneCollector, zoneName string) error {
	scanner := bufio.NewScanner(reader)
	scanner.Buffer(make([]byte, 64*1024), 2*1024*1024)
	lines := 0
	lastOwner := ""
	origin := zoneName
	for scanner.Scan() {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("read zone: %w", err)
		}
		rawLine := strings.SplitN(scanner.Text(), ";", 2)[0]
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "$") {
			if strings.HasPrefix(strings.ToUpper(line), "$ORIGIN") {
				fields := strings.Fields(line)
				if len(fields) >= 2 {
					if value := normalizeDomain(fields[1]); value != "" {
						origin = value
						collector.beginZone(origin)
					}
				}
			}
			continue
		}
		parts := strings.Fields(line)
		if len(parts) < 2 {
			continue
		}
		owner := parts[0]
		if len(rawLine) > 0 && (rawLine[0] == ' ' || rawLine[0] == '\t') {
			owner = lastOwner
		} else {
			parts = parts[1:]
		}
		if owner == "" {
			continue
		}
		owner = qualifyOwner(owner, origin)
		lastOwner = owner
		typeIndex := -1
		for i, part := range parts {
			upper := strings.ToUpper(part)
			if upper == "A" || upper == "AAAA" || upper == "NS" || upper == "SOA" || upper == "CNAME" {
				typeIndex = i
				break
			}
		}
		if typeIndex < 0 || typeIndex+1 >= len(parts) {
			continue
		}
		values := append([]string(nil), parts[typeIndex+1:]...)
		if strings.EqualFold(parts[typeIndex], "NS") {
			for index, value := range values {
				values[index] = qualifyOwner(value, origin)
			}
		}
		if err := collector.add(owner, parts[typeIndex], values); err != nil {
			return fmt.Errorf("write zone record: %w", err)
		}
		lines++
		if maxLines > 0 && lines >= maxLines {
			return nil
		}
	}
	if err := scanner.Err(); err != nil {
		return fmt.Errorf("scan zone: %w", err)
	}
	if coveredTLD := zoneCoverageTLD(origin); coveredTLD != "" {
		if err := collector.markCovered(coveredTLD); err != nil {
			return fmt.Errorf("record covered TLD: %w", err)
		}
	}
	return nil
}

func qualifyOwner(value, origin string) string {
	value = strings.TrimSpace(value)
	if value == "@" {
		return origin
	}
	if strings.HasSuffix(value, ".") || origin == "" || strings.Contains(value, ".") {
		return value
	}
	return value + "." + origin
}

func zoneNameFromURL(source string) string {
	u, err := url.Parse(source)
	if err != nil {
		return ""
	}
	name := strings.Trim(filepath.Base(u.Path), ".")
	name = strings.TrimSuffix(name, ".gz")
	name = strings.TrimSuffix(name, ".zone")
	name = strings.TrimSuffix(name, ".txt")
	if name != "" {
		return normalizeDomain(name)
	}
	return normalizeDomain(strings.TrimPrefix(u.Hostname(), "www."))
}

func exportParquet(ctx context.Context, duckdbPath, output, recordsPath string) error {
	if duckdbPath == "" {
		duckdbPath = "duckdb"
	}
	if dir := filepath.Dir(output); dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return fmt.Errorf("create parquet output directory: %w", err)
		}
	}
	template, err := sqlTemplates.ReadFile("sql/zones.sql")
	if err != nil {
		return fmt.Errorf("read embedded zones SQL: %w", err)
	}
	query := strings.Replace(string(template), "__OUTPUT_PATH__", quoteSQL(output), 1)
	query = strings.Replace(query, "__RECORDS_PATH__", quoteSQL(recordsPath), 1)
	cmd := newDuckDBCommand(ctx, duckdbPath, "-c", query)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		if text := strings.TrimSpace(stderr.String()); text != "" {
			return fmt.Errorf("export zones parquet: %w: %s", err, text)
		}
		return fmt.Errorf("export zones parquet: %w", err)
	}
	return nil
}

func readParquetApexes(ctx context.Context, duckdbPath, parquetPath string) ([]string, error) {
	if duckdbPath == "" {
		duckdbPath = "duckdb"
	}
	query := "SELECT apex FROM read_parquet(" + quoteSQL(parquetPath) + ") ORDER BY apex;"
	cmd := newDuckDBCommand(ctx, duckdbPath, "-json", "-c", query)
	output, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("read exported zone apexes: %w", err)
	}
	var rows []struct {
		Apex string `json:"apex"`
	}
	if err := json.Unmarshal(output, &rows); err != nil {
		return nil, fmt.Errorf("decode exported zone apexes: %w", err)
	}
	apexes := make([]string, 0, len(rows))
	for _, row := range rows {
		apexes = append(apexes, row.Apex)
	}
	return apexes, nil
}

func newDuckDBCommand(ctx context.Context, path string, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, path, args...)
	env := os.Environ()[:0]
	for _, value := range os.Environ() {
		if strings.HasPrefix(value, "CODEX_") {
			continue
		}
		env = append(env, value)
	}
	cmd.Env = env
	return cmd
}

func quoteSQL(value string) string {
	return "'" + strings.ReplaceAll(value, "'", "''") + "'"
}

func exportZoneFilter(ctx context.Context, duckdbPath, parquetPath, outFilter string, coveredTLDs []string) error {
	if duckdbPath == "" {
		duckdbPath = "duckdb"
	}
	query := "SET preserve_insertion_order=false; SELECT DISTINCT lower(trim(apex)) FROM read_parquet(" + quoteSQL(parquetPath) + ") WHERE apex IS NOT NULL AND apex <> '';"
	cmd := newDuckDBCommand(ctx, duckdbPath, "-csv", "-noheader", "-c", query)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return fmt.Errorf("open duckdb stdout pipe: %w", err)
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start duckdb filter stream: %w", err)
	}
	hashes := make([]uint64, 0, 65536)
	scanner := bufio.NewScanner(stdout)
	scanner.Buffer(make([]byte, 256*1024), 4*1024*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		line = strings.Trim(line, `"`)
		if line == "" {
			continue
		}
		hashes = append(hashes, zonefilter.HashApex(line))
	}
	scanErr := scanner.Err()
	waitErr := cmd.Wait()
	if scanErr != nil {
		return fmt.Errorf("read apex hashes from duckdb: %w", scanErr)
	}
	if waitErr != nil {
		if text := strings.TrimSpace(stderr.String()); text != "" {
			return fmt.Errorf("duckdb filter query failed: %w: %s", waitErr, text)
		}
		return fmt.Errorf("duckdb filter query failed: %w", waitErr)
	}
	filter, err := zonefilter.Build(hashes, coveredTLDs)
	if err != nil {
		return err
	}
	return filter.Save(outFilter)
}
