// Package evaluate implements the cross-version five-step state machine and
// five-state verdict classifier for jurieo/gpt-share-server instances.
package evaluate

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"
)

// RuleBaseline identifies the active fingerprint baseline verified against
// jurieo/gpt-share-server:20261127140856.
const RuleBaseline = "gpt-share-20261127140856-v4"

// Verdict is the final five-state classification for a probed hostname.
type Verdict string

const (
	VerdictPublicPurchaseCandidate Verdict = "PublicPurchaseCandidate"
	VerdictNeedsReview             Verdict = "NeedsReview"
	VerdictWAF                     Verdict = "WAF"
	VerdictBlocked                 Verdict = "Blocked"
	VerdictUnknown                 Verdict = "Unknown"
)

// FetchKind categorizes the transport outcome of a single HTTP request.
type FetchKind string

const (
	KindOK           FetchKind = "ok"
	KindWAFChallenge FetchKind = "waf_challenge"
	KindRateLimited  FetchKind = "rate_limited"
	KindNetworkError FetchKind = "network_error"
)

// FetchResponse is the normalized HTTP response returned by a Fetcher.
type FetchResponse struct {
	StatusCode  int
	Kind        FetchKind
	Reason      string
	Body        []byte
	Truncated   bool
	ContentType string
	RetryAfter  time.Duration
	Headers     map[string]string
}

// Fetcher performs a single GET request for a target path within a pinned host session.
type Fetcher interface {
	Fetch(ctx context.Context, path string, expectJSON bool) (FetchResponse, error)
}

// TransientError signals a retryable transport or rate-limit failure.
type TransientError struct {
	Kind       FetchKind
	RetryAfter time.Duration
	Err        error
}

func (e *TransientError) Error() string {
	if e.Err != nil {
		return fmt.Sprintf("transient %s: %v", e.Kind, e.Err)
	}
	return fmt.Sprintf("transient %s", e.Kind)
}

func (e *TransientError) Unwrap() error {
	return e.Err
}

// Evidence records structured proof collected across the five evaluation steps.
type Evidence struct {
	Baseline          string   `json:"baseline"`
	BackendVersion    string   `json:"backend_version,omitempty"`
	Theme             string   `json:"theme,omitempty"`
	RegistrationOpen  bool     `json:"registration_open,omitempty"`
	PaymentOpen       bool     `json:"payment_open,omitempty"`
	PlansAvailable    bool     `json:"plans_available,omitempty"`
	LoginRequired     bool     `json:"login_required,omitempty"`
	OfficialStatusHit bool     `json:"official_status_hit,omitempty"`
	MatchedSignals    []string `json:"matched_signals,omitempty"`
	HTTPStatusCodes   []int    `json:"http_status_codes,omitempty"`
}

// Result is the output of evaluating one candidate hostname.
type Result struct {
	Hostname string   `json:"hostname"`
	Origin   string   `json:"origin"`
	Verdict  Verdict  `json:"verdict"`
	Reason   string   `json:"reason,omitempty"`
	Evidence Evidence `json:"evidence"`
}

var (
	knownListJSHashes = map[string]struct{}{
		"ec022d83a443230577f0903562f98ccce286e7b562b0e460336e79dc6d57c5e4": {}, // 20261104115846
		"3f39a66ab7ece6cdbb55f3358a769bde5b70abdc846dd188372daa5706781ed9": {}, // 20261127140856
	}
	knownLaikeHTMLHashes = map[string]struct{}{
		"76bd767c1146e6f0693e951e87508aa8a933bd7bb590f4bee98acbd5494db22f": {}, // 20261104115846
		"6f400a9c9e8a50be425d0fef4ca8be40b461374c760f461839efe8939785488e": {}, // 20261127140856
	}
	knownLogoSVGHash = "f6005b450af4155139c4d8ff7c0d996042249f7a4cff6ed03a0617677f9d6bba"
	validStatusEnums = map[string]struct{}{
		"正常运行": {},
		"部分故障": {},
		"故障":   {},
	}
)

// Evaluate executes the progressive five-step state machine against one target.
// Transient network/rate-limit errors return a *TransientError for retry scheduling.
// WAF challenges terminate probing immediately with VerdictWAF.
func Evaluate(ctx context.Context, fetcher Fetcher, hostname, origin string) (Result, error) {
	res := Result{
		Hostname: hostname,
		Origin:   origin,
		Verdict:  VerdictUnknown,
		Evidence: Evidence{Baseline: RuleBaseline},
	}
	if fetcher == nil {
		return res, fmt.Errorf("evaluate %s: nil fetcher", hostname)
	}

	var identityConfirmed bool
	var accessBlocked bool
	var blockReason string

	// Step 1: GET /frontend-api/getConfig (primary entry + negative fast-circuit).
	resp1, err := fetcher.Fetch(ctx, "/frontend-api/getConfig", true)
	if err != nil {
		return res, &TransientError{Kind: KindNetworkError, Err: err}
	}
	res.Evidence.HTTPStatusCodes = append(res.Evidence.HTTPStatusCodes, resp1.StatusCode)
	switch resp1.Kind {
	case KindWAFChallenge:
		res.Verdict = VerdictWAF
		res.Reason = defaultReason(resp1.Reason, "waf_challenge")
		return res, nil
	case KindRateLimited, KindNetworkError:
		return res, &TransientError{Kind: resp1.Kind, RetryAfter: resp1.RetryAfter, Err: errors.New(defaultReason(resp1.Reason, string(resp1.Kind)))}
	}

	if resp1.StatusCode == 403 || resp1.StatusCode == 451 {
		accessBlocked = true
		blockReason = fmt.Sprintf("http_%d", resp1.StatusCode)
	} else if resp1.StatusCode == 200 {
		if obj, decErr := DecodeStrictJSONObject(resp1.Body); decErr == nil {
			if parseConfigPayload(obj, &res.Evidence) {
				identityConfirmed = true
			}
		} else if shouldFastCircuit(resp1.Body) {
			res.Verdict = VerdictUnknown
			res.Reason = "negative_fast_circuit"
			return res, nil
		}
	} else if shouldFastCircuit(resp1.Body) && resp1.StatusCode != 401 && resp1.StatusCode != 405 {
		res.Verdict = VerdictUnknown
		res.Reason = "negative_fast_circuit"
		return res, nil
	}

	// Step 2: GET /frontend-api/getLoginConfig.
	resp2, err := fetcher.Fetch(ctx, "/frontend-api/getLoginConfig", true)
	if err != nil {
		return finalizeAfterPartial(res, identityConfirmed, accessBlocked, blockReason, &TransientError{Kind: KindNetworkError, Err: err})
	}
	res.Evidence.HTTPStatusCodes = append(res.Evidence.HTTPStatusCodes, resp2.StatusCode)
	switch resp2.Kind {
	case KindWAFChallenge:
		if identityConfirmed {
			return finalizeConfirmed(res), nil
		}
		res.Verdict = VerdictWAF
		res.Reason = defaultReason(resp2.Reason, "waf_challenge")
		return res, nil
	case KindRateLimited, KindNetworkError:
		return finalizeAfterPartial(res, identityConfirmed, accessBlocked, blockReason, &TransientError{Kind: resp2.Kind, RetryAfter: resp2.RetryAfter})
	}
	if resp2.StatusCode == 403 || resp2.StatusCode == 451 {
		accessBlocked = true
		if blockReason == "" {
			blockReason = fmt.Sprintf("http_%d", resp2.StatusCode)
		}
	} else if resp2.StatusCode == 200 {
		if obj, decErr := DecodeStrictJSONObject(resp2.Body); decErr == nil {
			if parseLoginConfigPayload(obj, &res.Evidence) {
				identityConfirmed = true
			}
		}
	}

	// Step 3: Cross-version static fingerprints (only when identity not yet confirmed).
	if !identityConfirmed {
		staticHit, wafReason, tErr := probeStaticFingerprints(ctx, fetcher, &res.Evidence)
		if tErr != nil {
			return finalizeAfterPartial(res, false, accessBlocked, blockReason, tErr)
		}
		if wafReason != "" {
			res.Verdict = VerdictWAF
			res.Reason = wafReason
			return res, nil
		}
		if staticHit {
			identityConfirmed = true
		}
	}

	// Step 4: GET /frontend-api/getOfficialStatus.
	if !identityConfirmed || !res.Evidence.OfficialStatusHit {
		resp4, err := fetcher.Fetch(ctx, "/frontend-api/getOfficialStatus", true)
		if err != nil {
			return finalizeAfterPartial(res, identityConfirmed, accessBlocked, blockReason, &TransientError{Kind: KindNetworkError, Err: err})
		}
		res.Evidence.HTTPStatusCodes = append(res.Evidence.HTTPStatusCodes, resp4.StatusCode)
		if resp4.Kind == KindWAFChallenge {
			if identityConfirmed {
				return finalizeConfirmed(res), nil
			}
			res.Verdict = VerdictWAF
			res.Reason = defaultReason(resp4.Reason, "waf_challenge")
			return res, nil
		}
		if resp4.Kind == KindOK && resp4.StatusCode == 200 {
			if obj, decErr := DecodeStrictJSONObject(resp4.Body); decErr == nil {
				if parseOfficialStatusPayload(obj, &res.Evidence) {
					identityConfirmed = true
				}
			}
		}
	}

	if !identityConfirmed {
		if accessBlocked {
			res.Verdict = VerdictBlocked
			res.Reason = defaultReason(blockReason, "access_blocked")
			return res, nil
		}
		res.Verdict = VerdictUnknown
		res.Reason = "no_target_signature"
		return res, nil
	}

	// Step 5: GET /frontend-api/getSubType (availability / purchase check for confirmed targets).
	resp5, err := fetcher.Fetch(ctx, "/frontend-api/getSubType", true)
	if err == nil && resp5.Kind == KindOK && resp5.StatusCode == 200 {
		res.Evidence.HTTPStatusCodes = append(res.Evidence.HTTPStatusCodes, resp5.StatusCode)
		if obj, decErr := DecodeStrictJSONObject(resp5.Body); decErr == nil {
			parseSubTypePayload(obj, &res.Evidence)
		}
	}

	return finalizeConfirmed(res), nil
}

func finalizeConfirmed(res Result) Result {
	if res.Evidence.PlansAvailable || res.Evidence.RegistrationOpen || res.Evidence.PaymentOpen {
		res.Verdict = VerdictPublicPurchaseCandidate
		res.Reason = "confirmed_public_purchase"
		return res
	}
	res.Verdict = VerdictNeedsReview
	if res.Evidence.LoginRequired {
		res.Reason = "confirmed_login_required"
	} else {
		res.Reason = "confirmed_identity_restricted"
	}
	return res
}

func finalizeAfterPartial(res Result, confirmed, blocked bool, blockReason string, tErr error) (Result, error) {
	if confirmed {
		return finalizeConfirmed(res), nil
	}
	if blocked {
		res.Verdict = VerdictBlocked
		res.Reason = defaultReason(blockReason, "access_blocked")
		return res, nil
	}
	return res, tErr
}

func probeStaticFingerprints(ctx context.Context, fetcher Fetcher, ev *Evidence) (hit bool, wafReason string, err error) {
	// 3a. /laike/index.html (structural + multi-version hash)
	respHTML, err := fetcher.Fetch(ctx, "/laike/index.html", false)
	if err != nil {
		return false, "", &TransientError{Kind: KindNetworkError, Err: err}
	}
	ev.HTTPStatusCodes = append(ev.HTTPStatusCodes, respHTML.StatusCode)
	if respHTML.Kind == KindWAFChallenge {
		return false, defaultReason(respHTML.Reason, "waf_challenge"), nil
	}
	if respHTML.Kind == KindOK && respHTML.StatusCode == 200 {
		bodyStr := string(respHTML.Body)
		sum := sha256Hex(respHTML.Body)
		if _, ok := knownLaikeHTMLHashes[sum]; ok {
			ev.MatchedSignals = append(ev.MatchedSignals, "static:laike_index_hash")
			return true, "", nil
		}
		if strings.Contains(bodyStr, "localStorage.getItem('laike_theme')") && strings.Contains(bodyStr, "/laike/assets/") {
			ev.MatchedSignals = append(ev.MatchedSignals, "static:laike_index_structure")
			return true, "", nil
		}
	}

	// 3b. /laike/logo.svg (stable 454-byte icon hash across builds)
	respLogo, err := fetcher.Fetch(ctx, "/laike/logo.svg", false)
	if err != nil {
		return false, "", &TransientError{Kind: KindNetworkError, Err: err}
	}
	ev.HTTPStatusCodes = append(ev.HTTPStatusCodes, respLogo.StatusCode)
	if respLogo.Kind == KindWAFChallenge {
		return false, defaultReason(respLogo.Reason, "waf_challenge"), nil
	}
	if respLogo.Kind == KindOK && respLogo.StatusCode == 200 && len(respLogo.Body) == 454 && sha256Hex(respLogo.Body) == knownLogoSVGHash {
		ev.MatchedSignals = append(ev.MatchedSignals, "static:laike_logo_hash")
		return true, "", nil
	}

	// 3c. /list.js (structural prefix + multi-version hash)
	respJS, err := fetcher.Fetch(ctx, "/list.js", false)
	if err != nil {
		return false, "", &TransientError{Kind: KindNetworkError, Err: err}
	}
	ev.HTTPStatusCodes = append(ev.HTTPStatusCodes, respJS.StatusCode)
	if respJS.Kind == KindWAFChallenge {
		return false, defaultReason(respJS.Reason, "waf_challenge"), nil
	}
	if respJS.Kind == KindOK && respJS.StatusCode == 200 {
		sum := sha256Hex(respJS.Body)
		if _, ok := knownListJSHashes[sum]; ok {
			ev.MatchedSignals = append(ev.MatchedSignals, "static:list_js_hash")
			return true, "", nil
		}
		bodyStr := string(respJS.Body)
		if strings.Contains(bodyStr, "isEnabledVoice") && strings.Contains(bodyStr, "/frontend-api/") {
			ev.MatchedSignals = append(ev.MatchedSignals, "static:list_js_structure")
			return true, "", nil
		}
	}
	return false, "", nil
}

func shouldFastCircuit(body []byte) bool {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) > 0 && trimmed[0] == '{' {
		return false
	}
	sample := trimmed
	if len(sample) > 4096 {
		sample = sample[:4096]
	}
	lower := strings.ToLower(string(sample))
	for _, token := range []string{"gpt", "share", "laike", "pastel", "frontend-api"} {
		if strings.Contains(lower, token) {
			return false
		}
	}
	return true
}

func parseConfigPayload(obj map[string]any, ev *Evidence) bool {
	code, hasCode := asInt(obj["code"])
	if !hasCode || code != 1 {
		return false
	}
	data, _ := obj["data"].(map[string]any)
	if data == nil {
		data = obj
	}
	var matched bool
	if ver, ok := data["backendVersion"].(string); ok && isFourteenDigitTimestamp(ver) {
		ev.BackendVersion = ver
		ev.MatchedSignals = append(ev.MatchedSignals, "api:getConfig:backendVersion")
		matched = true
	}
	proprietaryKeys := 0
	for _, key := range []string{"chatgptNotice", "claudeNotice", "grokNotice", "geminiNotice", "mjNotice", "insiteBuy", "isEnableMailRegister", "isEnabledQuickStart", "systemNotice"} {
		if _, ok := data[key]; ok {
			proprietaryKeys++
		}
	}
	if proprietaryKeys >= 2 {
		ev.MatchedSignals = append(ev.MatchedSignals, "api:getConfig:keys")
		matched = true
	}
	if asBool(data["isEnableRegister"]) || asBool(data["isEnableMailRegister"]) || asBool(data["isEnabledQuickStart"]) {
		ev.RegistrationOpen = true
	}
	if asBool(data["insiteBuy"]) || asBool(data["isEnabledPay"]) || asBool(data["isEnablePay"]) {
		ev.PaymentOpen = true
	}
	return matched
}

func parseLoginConfigPayload(obj map[string]any, ev *Evidence) bool {
	data, _ := obj["data"].(map[string]any)
	if data == nil {
		data = obj
	}
	var matched bool
	if theme, ok := data["theme"].(string); ok && theme != "" {
		ev.Theme = theme
		switch strings.Trim(strings.ToLower(theme), "/") {
		case "laike", "pastel", "user", "user-new":
			ev.MatchedSignals = append(ev.MatchedSignals, "api:getLoginConfig:theme")
			matched = true
		}
	}
	if _, hasSiteLogo := data["siteLogo"]; hasSiteLogo {
		if _, hasWechat := data["isEnabledWechat"]; hasWechat {
			ev.MatchedSignals = append(ev.MatchedSignals, "api:getLoginConfig:fields")
			matched = true
		}
	}
	if asBool(data["isEnableRegister"]) || asBool(data["isEnableMailRegister"]) || asBool(data["isEnabledQuickStart"]) {
		ev.RegistrationOpen = true
	}
	return matched
}

func parseOfficialStatusPayload(obj map[string]any, ev *Evidence) bool {
	data, _ := obj["data"].(map[string]any)
	if data == nil {
		data = obj
	}
	required := []string{"chatgptStatus", "claudeStatus", "claudeCodeStatus", "grokStatus"}
	for _, key := range required {
		val, ok := data[key].(string)
		if !ok {
			return false
		}
		if _, valid := validStatusEnums[strings.TrimSpace(val)]; !valid {
			return false
		}
	}
	ev.OfficialStatusHit = true
	ev.MatchedSignals = append(ev.MatchedSignals, "api:getOfficialStatus")
	return true
}

func parseSubTypePayload(obj map[string]any, ev *Evidence) {
	code, hasCode := asInt(obj["code"])
	if !hasCode {
		return
	}
	if code == -1 {
		ev.LoginRequired = true
		ev.MatchedSignals = append(ev.MatchedSignals, "api:getSubType:login_required")
		return
	}
	if code == 1 {
		if items, ok := obj["data"].([]any); ok && len(items) > 0 {
			ev.PlansAvailable = true
			ev.MatchedSignals = append(ev.MatchedSignals, "api:getSubType:available")
		}
	}
}

// DecodeStrictJSONObject decodes a JSON object while rejecting duplicate keys
// at any nesting level.
func DecodeStrictJSONObject(data []byte) (map[string]any, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	val, err := decodeStrictValue(dec)
	if err != nil {
		return nil, err
	}
	obj, ok := val.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("expected JSON object")
	}
	if extra, err := dec.Token(); err != io.EOF {
		return nil, fmt.Errorf("unexpected trailing JSON token %v: %w", extra, err)
	}
	return obj, nil
}

func decodeStrictValue(dec *json.Decoder) (any, error) {
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	delim, isDelim := tok.(json.Delim)
	if !isDelim {
		return tok, nil
	}
	switch delim {
	case '{':
		obj := make(map[string]any)
		for dec.More() {
			keyTok, err := dec.Token()
			if err != nil {
				return nil, err
			}
			key, ok := keyTok.(string)
			if !ok {
				return nil, fmt.Errorf("expected string key, got %T", keyTok)
			}
			if _, exists := obj[key]; exists {
				return nil, fmt.Errorf("duplicate JSON key %q", key)
			}
			val, err := decodeStrictValue(dec)
			if err != nil {
				return nil, err
			}
			obj[key] = val
		}
		endTok, err := dec.Token()
		if err != nil {
			return nil, err
		}
		if endDelim, ok := endTok.(json.Delim); !ok || endDelim != '}' {
			return nil, fmt.Errorf("expected closing brace")
		}
		return obj, nil
	case '[':
		items := make([]any, 0)
		for dec.More() {
			item, err := decodeStrictValue(dec)
			if err != nil {
				return nil, err
			}
			items = append(items, item)
		}
		endTok, err := dec.Token()
		if err != nil {
			return nil, err
		}
		if endDelim, ok := endTok.(json.Delim); !ok || endDelim != ']' {
			return nil, fmt.Errorf("expected closing bracket")
		}
		return items, nil
	default:
		return nil, fmt.Errorf("unexpected delimiter %q", delim)
	}
}

func isFourteenDigitTimestamp(value string) bool {
	if len(value) != 14 {
		return false
	}
	for i := 0; i < len(value); i++ {
		if value[i] < '0' || value[i] > '9' {
			return false
		}
	}
	_, err := time.Parse("20060102150405", value)
	return err == nil
}

func asInt(v any) (int64, bool) {
	switch n := v.(type) {
	case json.Number:
		i, err := n.Int64()
		return i, err == nil
	case float64:
		return int64(n), true
	case int:
		return int64(n), true
	case int64:
		return n, true
	default:
		return 0, false
	}
}

func asBool(v any) bool {
	switch b := v.(type) {
	case bool:
		return b
	case json.Number:
		i, err := b.Int64()
		return err == nil && i != 0
	case string:
		return strings.EqualFold(b, "true") || b == "1"
	default:
		return false
	}
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func defaultReason(value, fallback string) string {
	if strings.TrimSpace(value) != "" {
		return value
	}
	return fallback
}
