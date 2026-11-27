package zones

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"
)

// DefaultLogListURL is Chrome's v3 tiled log list.
const DefaultLogListURL = "https://www.gstatic.com/ct/log_list/v3/log_list.json"

type logList struct {
	Operators []logOperator `json:"operators"`
}

type logOperator struct {
	Name      string           `json:"name"`
	Logs      []logDescription `json:"logs"`
	TiledLogs []tiledLog       `json:"tiled_logs"`
}

type logDescription struct {
	Description   string                     `json:"description"`
	URL           string                     `json:"url"`
	MonitoringURL string                     `json:"monitoring_url"`
	Temporal      timeInterval               `json:"temporal_interval"`
	State         map[string]json.RawMessage `json:"state"`
}

type tiledLog struct {
	Description   string                     `json:"description"`
	MonitoringURL string                     `json:"monitoring_url"`
	Temporal      timeInterval               `json:"temporal_interval"`
	URL           string                     `json:"url"`
	State         map[string]json.RawMessage `json:"state"`
}

type timeInterval struct {
	Start          string `json:"start"`
	End            string `json:"end"`
	StartInclusive string `json:"start_inclusive"`
	EndExclusive   string `json:"end_exclusive"`
}

// FetchShards selects usable tiled logs from a Chrome log-list response.
func FetchShards(ctx context.Context, client *http.Client, endpoint string, now time.Time) (shards []Shard, retErr error) {
	if endpoint == "" {
		endpoint = DefaultLogListURL
	}
	if client == nil {
		client = NewHTTPClient()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, fmt.Errorf("create CT log-list request: %w", err)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch CT log list: %w", err)
	}
	defer func() {
		if closeErr := resp.Body.Close(); closeErr != nil && retErr == nil {
			retErr = fmt.Errorf("close CT log-list response: %w", closeErr)
		}
	}()
	if resp.StatusCode/100 != 2 {
		return nil, fmt.Errorf("CT log list returned HTTP %s", resp.Status)
	}
	var list logList
	if err := json.NewDecoder(resp.Body).Decode(&list); err != nil {
		return nil, fmt.Errorf("decode CT log list: %w", err)
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	seenNames := make(map[string]int)
	for _, operator := range list.Operators {
		provider := classifyProvider(operator.Name)
		if provider == "" {
			continue
		}
		for index, tile := range operator.TiledLogs {
			if !isUsableState(tile.State) {
				continue
			}
			monitoringURL := strings.TrimRight(strings.TrimSpace(tile.MonitoringURL), "/")
			if monitoringURL == "" || !validTemporal(tile.Temporal, now, provider) {
				continue
			}
			name := shardSlug(strings.TrimSpace(tile.Description), provider, index)
			if count := seenNames[name]; count > 0 {
				seenNames[name] = count + 1
				name = fmt.Sprintf("%s_%d", name, count+1)
			} else {
				seenNames[name] = 1
			}
			logURL := strings.TrimRight(strings.TrimSpace(tile.URL), "/")
			shards = append(shards, Shard{Name: name, LogURL: logURL, MonitoringURL: monitoringURL, Provider: provider})
		}
	}
	if len(shards) == 0 {
		return nil, fmt.Errorf("CT log list contained no usable tiled logs")
	}
	return shards, nil
}

func shardSlug(value, provider string, index int) string {
	value = strings.ToLower(strings.TrimSpace(value))
	var builder strings.Builder
	lastUnderscore := false
	for _, r := range value {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' {
			builder.WriteRune(r)
			lastUnderscore = false
			continue
		}
		if !lastUnderscore {
			builder.WriteByte('_')
			lastUnderscore = true
		}
	}
	slug := strings.Trim(builder.String(), "_")
	if slug == "" {
		slug = fmt.Sprintf("%s_%d", strings.ToLower(provider), index)
	}
	return slug
}

func classifyProvider(value string) string {
	value = strings.ToLower(value)
	switch {
	case strings.Contains(value, "let's encrypt"), strings.Contains(value, "lets encrypt"):
		return "lets-encrypt"
	case strings.Contains(value, "geomys"):
		return "geomys"
	case strings.Contains(value, "google"):
		return "google"
	default:
		return ""
	}
}

func isUsableState(state map[string]json.RawMessage) bool {
	if len(state) == 0 {
		return true
	}
	for _, stateName := range []string{"usable", "readonly", "qualified"} {
		if _, present := state[stateName]; present {
			return true
		}
	}
	return false
}

func validTemporal(interval timeInterval, now time.Time, provider string) bool {
	lookback := 200 * 24 * time.Hour
	if provider == "lets-encrypt" {
		lookback = 90 * 24 * time.Hour
	}
	cutoff := now.Add(-lookback)
	start, end := parseInterval(interval)
	if end.IsZero() {
		end = now.Add(365 * 24 * time.Hour)
	}
	if start.IsZero() {
		start = time.Unix(0, 0).UTC()
	}
	return !end.Before(cutoff) && !start.After(now)
}

func parseInterval(interval timeInterval) (time.Time, time.Time) {
	start := interval.Start
	if start == "" {
		start = interval.StartInclusive
	}
	end := interval.End
	if end == "" {
		end = interval.EndExclusive
	}
	return parseIntervalTime(start), parseIntervalTime(end)
}

func parseIntervalTime(value string) time.Time {
	value = strings.TrimSpace(value)
	if value == "" {
		return time.Time{}
	}
	if millis, err := time.ParseDuration(value + "ms"); err == nil && !strings.ContainsAny(value, "-T:") {
		return time.Unix(0, millis.Nanoseconds()).UTC()
	}
	for _, layout := range []string{time.RFC3339Nano, "2006-01-02", "2006-01-02T15:04:05Z"} {
		if parsed, err := time.Parse(layout, value); err == nil {
			return parsed.UTC()
		}
	}
	return time.Time{}
}
