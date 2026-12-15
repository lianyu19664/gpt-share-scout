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
	"sort"
	"strings"
	"sync"
	"time"
)

// RuleBaseline identifies the active fingerprint baseline verified against
// jurieo/gpt-share-server:20261215175424.
const RuleBaseline = "gpt-share-20261215175424-v9"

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

// JSONPoster is an optional extension implemented by Fetchers that support JSON POST requests
// (used for Step 6 fleet inspection via /frontend-api/carpage).
type JSONPoster interface {
	PostJSON(ctx context.Context, path string, payload []byte) (FetchResponse, error)
}

// OriginIPProvider is an optional extension returning the non-CDN origin IP
// for same-backend clustering.
type OriginIPProvider interface {
	NonCDNOriginIP() string
}

// ConcurrentFetcher is an optional extension indicating that Fetch/PostJSON
// calls are safe to issue concurrently over a shared HTTP/2 connection.
type ConcurrentFetcher interface {
	SupportsConcurrentFetch() bool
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

// Evidence records structured proof collected across the evaluation state machine,
// including product authorization, ChatGPT subscription/Pro-tier capabilities,
// live fleet counts, and an aggregated usage maturity profile.
type Evidence struct {
	Baseline                string   `json:"baseline"`
	BackendVersion          string   `json:"backend_version,omitempty"`
	Theme                   string   `json:"theme,omitempty"`
	SiteName                string   `json:"site_name,omitempty"`
	RegistrationOpen        bool     `json:"registration_open,omitempty"`
	PaymentOpen             bool     `json:"payment_open,omitempty"`
	HasFaka                 bool     `json:"has_faka,omitempty"`
	VoiceEnabled            bool     `json:"voice_enabled,omitempty"`
	PlansAvailable          bool     `json:"plans_available,omitempty"`
	LoginRequired           bool     `json:"login_required,omitempty"`
	OfficialStatusHit       bool     `json:"official_status_hit,omitempty"`
	HasChatGPT              bool     `json:"has_chatgpt,omitempty"`
	HasChatGPTPlus          bool     `json:"has_chatgpt_plus,omitempty"`
	HasChatGPTPro           bool     `json:"has_chatgpt_pro,omitempty"`
	HasFreeChatGPT          bool     `json:"has_free_chatgpt,omitempty"`
	ProCarListEnabled       bool     `json:"pro_car_list_enabled,omitempty"`
	ChatGPTTier             string   `json:"chatgpt_tier,omitempty"`
	ProEvidence             string   `json:"pro_evidence,omitempty"`
	AuthorizedProducts      []string `json:"authorized_products,omitempty"`
	OAuthProviders          []string `json:"oauth_providers,omitempty"`
	PlanCount               int      `json:"plan_count,omitempty"`
	ChatGPTPlanCount        int      `json:"chatgpt_plan_count,omitempty"`
	ChatGPTPlusPlanCount    int      `json:"chatgpt_plus_plan_count,omitempty"`
	ChatGPTProPlanCount     int      `json:"chatgpt_pro_plan_count,omitempty"`
	ChatGPTStatus           string   `json:"chatgpt_status,omitempty"`
	ChatGPTWorkEnabled      bool     `json:"chatgpt_work_enabled,omitempty"`
	CodexEnabled            bool     `json:"codex_enabled,omitempty"`
	CrossChatEnabled        bool     `json:"cross_chat_enabled,omitempty"`
	FileBackupEnabled       bool     `json:"file_backup_enabled,omitempty"`
	ShowUsageEnabled        bool     `json:"show_usage_enabled,omitempty"`
	ChatBuySubEnabled       bool     `json:"chat_buy_sub_enabled,omitempty"`
	ChatGPTCustomGroupNames []string `json:"chatgpt_custom_group_names,omitempty"`
	ChatGPTAPIIncluded      bool     `json:"chatgpt_api_included,omitempty"`
	ChatGPTMinPrice         float64  `json:"chatgpt_min_price,omitempty"`
	ChatGPTPlusMinPrice     float64  `json:"chatgpt_plus_min_price,omitempty"`
	ChatGPTPlusMinDays      int      `json:"chatgpt_plus_min_days,omitempty"`
	ChatGPTProMinPrice      float64  `json:"chatgpt_pro_min_price,omitempty"`
	ChatGPTProMinDays       int      `json:"chatgpt_pro_min_days,omitempty"`
	ChatGPTProDailyPrice    float64  `json:"chatgpt_pro_daily_price,omitempty"`
	ChatGPTProDailyPlanDays int      `json:"chatgpt_pro_daily_plan_days,omitempty"`
	ChatGPTBillingTypes     []string `json:"chatgpt_billing_types,omitempty"`
	ChatGPTQuotaSummary     string   `json:"chatgpt_quota_summary,omitempty"`
	ChatGPTCarTotal         int      `json:"chatgpt_car_total,omitempty"`
	ChatGPTCarOnline        int      `json:"chatgpt_car_online,omitempty"`
	ChatGPTCarReady         int      `json:"chatgpt_car_ready,omitempty"`
	ChatGPTCarBusy          int      `json:"chatgpt_car_busy,omitempty"`
	ChatGPTProCarCount      int      `json:"chatgpt_pro_car_count,omitempty"`
	ChatGPTProCarOnline     int      `json:"chatgpt_pro_car_online,omitempty"`
	ChatGPTProCarWithUsage  int      `json:"chatgpt_pro_car_with_usage,omitempty"`
	ChatGPTTeamCarCount     int      `json:"chatgpt_team_car_count,omitempty"`
	ChatGPTPlusCarCount     int      `json:"chatgpt_plus_car_count,omitempty"`
	ChatGPTWorkCarCount     int      `json:"chatgpt_work_car_count,omitempty"`
	ChatGPTFreeCarTotal     int      `json:"chatgpt_free_car_total,omitempty"`
	ChatGPTDeepResearchCars int      `json:"chatgpt_deep_research_cars,omitempty"`
	ChatGPTImageGenCars     int      `json:"chatgpt_image_gen_cars,omitempty"`
	ChatGPTCodexUsageCars   int      `json:"chatgpt_codex_usage_cars,omitempty"`
	IsProxy                 bool     `json:"is_proxy,omitempty"`
	OriginIP                string   `json:"origin_ip,omitempty"`
	TurnstileSiteKey        string   `json:"turnstile_site_key,omitempty"`
	FakaURL                 string   `json:"faka_url,omitempty"`
	CustomLogoURL           string   `json:"custom_logo_url,omitempty"`
	NoticeHash              string   `json:"notice_hash,omitempty"`
	PlanSetHash             string   `json:"plan_set_hash,omitempty"`
	CarPoolHash             string   `json:"car_pool_hash,omitempty"`
	UsageLevel              string   `json:"usage_level,omitempty"`
	UsageScore              int      `json:"usage_score,omitempty"`
	MatchedSignals          []string `json:"matched_signals,omitempty"`
	HTTPStatusCodes         []int    `json:"http_status_codes,omitempty"`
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
		"cb01f7533225dc3ecf461e3b2daa3368204c25144e4b811241865b7db9e4cb7c": {}, // 20261215175424
	}
	knownPastelHTMLHashes = map[string]struct{}{
		"9277510bd493faf64e281aa5d83634805feb2801f60e5c0a7af17b4b6a056e59": {}, // 20261215175424
	}
	knownLaikeHTMLHashes = map[string]struct{}{
		"76bd767c1146e6f0693e951e87508aa8a933bd7bb590f4bee98acbd5494db22f": {}, // 20261104115846
		"6f400a9c9e8a50be425d0fef4ca8be40b461374c760f461839efe8939785488e": {}, // 20261127140856
		"771aaadad864df56e48259b5e4458367d4ddf42b0923ca18afa81d4da2727e72": {}, // 20261215175424 (legacy)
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
			} else if isUnrelatedJSON(obj, resp1.Body) {
				res.Verdict = VerdictUnknown
				res.Reason = "negative_fast_circuit_json"
				return res, nil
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

	// Fast path: once Step 1 confirms target identity on a concurrent-safe
	// HTTP/2 session, multiplex Steps 2/4/5/6 in parallel and merge deterministically.
	if identityConfirmed {
		if cf, ok := fetcher.(ConcurrentFetcher); ok && cf.SupportsConcurrentFetch() {
			return enrichConfirmedConcurrent(ctx, fetcher, res), nil
		}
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
		if accessBlocked && !identityConfirmed {
			res.Verdict = VerdictBlocked
			res.Reason = defaultReason(blockReason, fmt.Sprintf("http_%d", resp2.StatusCode))
			return res, nil
		}
		accessBlocked = true
		if blockReason == "" {
			blockReason = fmt.Sprintf("http_%d", resp2.StatusCode)
		}
	} else if resp2.StatusCode == 200 {
		if obj, decErr := DecodeStrictJSONObject(resp2.Body); decErr == nil {
			if parseLoginConfigPayload(obj, &res.Evidence) {
				identityConfirmed = true
			} else if !identityConfirmed && !accessBlocked && isUnrelatedJSON(obj, resp2.Body) {
				res.Verdict = VerdictUnknown
				res.Reason = "negative_fast_circuit_step2_json"
				return res, nil
			}
		} else if !identityConfirmed && !accessBlocked && shouldFastCircuit(resp2.Body) {
			res.Verdict = VerdictUnknown
			res.Reason = "negative_fast_circuit_step2"
			return res, nil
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

	// Step 5: GET /frontend-api/getSubType (availability, ChatGPT Plus/Pro plan & pricing inspection).
	resp5, err := fetcher.Fetch(ctx, "/frontend-api/getSubType", true)
	if err == nil && resp5.Kind == KindOK && resp5.StatusCode == 200 {
		res.Evidence.HTTPStatusCodes = append(res.Evidence.HTTPStatusCodes, resp5.StatusCode)
		if obj, decErr := DecodeStrictJSONObject(resp5.Body); decErr == nil {
			parseSubTypePayload(obj, &res.Evidence)
		}
	}

	// Step 6: Optional POST /frontend-api/carpage (inspect public/guest ChatGPT fleet for Pro/Team/Plus, load & capability quotas).
	if poster, ok := fetcher.(JSONPoster); ok {
		resp6, postErr := poster.PostJSON(ctx, "/frontend-api/carpage", []byte(`{"page":1,"size":200}`))
		if postErr == nil && resp6.Kind == KindOK && resp6.StatusCode == 200 {
			res.Evidence.HTTPStatusCodes = append(res.Evidence.HTTPStatusCodes, resp6.StatusCode)
			if obj, decErr := DecodeStrictJSONObject(resp6.Body); decErr == nil {
				parseCarpagePayload(obj, &res.Evidence, false)
			}
		}
		if res.Evidence.HasFreeChatGPT {
			resp6Free, freeErr := poster.PostJSON(ctx, "/frontend-api/carpage?isPublicFleet=1", []byte(`{"page":1,"size":200}`))
			if freeErr == nil && resp6Free.Kind == KindOK && resp6Free.StatusCode == 200 {
				res.Evidence.HTTPStatusCodes = append(res.Evidence.HTTPStatusCodes, resp6Free.StatusCode)
				if obj, decErr := DecodeStrictJSONObject(resp6Free.Body); decErr == nil {
					parseCarpagePayload(obj, &res.Evidence, true)
				}
			}
		}
	}

	if ipProv, ok := fetcher.(OriginIPProvider); ok {
		res.Evidence.OriginIP = strings.TrimSpace(ipProv.NonCDNOriginIP())
	}
	return finalizeConfirmed(res), nil
}

func finalizeConfirmed(res Result) Result {
	computeUsageProfile(&res.Evidence)
	if res.Evidence.PlansAvailable || res.Evidence.RegistrationOpen || res.Evidence.PaymentOpen || res.Evidence.HasFaka {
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
	// 3a. /pastel/index.html (primary SPA in 202612+ builds where /laike/ is removed)
	respPastel, err := fetcher.Fetch(ctx, "/pastel/index.html", false)
	if err != nil {
		return false, "", &TransientError{Kind: KindNetworkError, Err: err}
	}
	ev.HTTPStatusCodes = append(ev.HTTPStatusCodes, respPastel.StatusCode)
	if respPastel.Kind == KindWAFChallenge {
		return false, defaultReason(respPastel.Reason, "waf_challenge"), nil
	}
	if respPastel.Kind == KindOK && respPastel.StatusCode == 200 {
		bodyStr := string(respPastel.Body)
		sum := sha256Hex(respPastel.Body)
		if _, ok := knownPastelHTMLHashes[sum]; ok {
			ev.MatchedSignals = append(ev.MatchedSignals, "static:pastel_index_hash")
			return true, "", nil
		}
		if strings.Contains(bodyStr, "/pastel/logo.svg") && strings.Contains(bodyStr, "/pastel/assets/") {
			ev.MatchedSignals = append(ev.MatchedSignals, "static:pastel_index_structure")
			return true, "", nil
		}
	}

	// 3b. /pastel/logo.svg (stable 454-byte icon hash across builds)
	respPastelLogo, err := fetcher.Fetch(ctx, "/pastel/logo.svg", false)
	if err != nil {
		return false, "", &TransientError{Kind: KindNetworkError, Err: err}
	}
	ev.HTTPStatusCodes = append(ev.HTTPStatusCodes, respPastelLogo.StatusCode)
	if respPastelLogo.Kind == KindWAFChallenge {
		return false, defaultReason(respPastelLogo.Reason, "waf_challenge"), nil
	}
	if respPastelLogo.Kind == KindOK && respPastelLogo.StatusCode == 200 && len(respPastelLogo.Body) == 454 && sha256Hex(respPastelLogo.Body) == knownLogoSVGHash {
		ev.MatchedSignals = append(ev.MatchedSignals, "static:pastel_logo_hash")
		return true, "", nil
	}

	// 3c. /laike/index.html (legacy structural + multi-version hash)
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

func enrichConfirmedConcurrent(ctx context.Context, fetcher Fetcher, res Result) Result {
	type fetchOutcome struct {
		resp FetchResponse
		err  error
	}
	var (
		loginOut  fetchOutcome
		statusOut fetchOutcome
		subOut    fetchOutcome
		carOut    fetchOutcome
		freeOut   fetchOutcome
		wg        sync.WaitGroup
	)

	wg.Add(3)
	go func() {
		defer wg.Done()
		loginOut.resp, loginOut.err = fetcher.Fetch(ctx, "/frontend-api/getLoginConfig", true)
	}()
	go func() {
		defer wg.Done()
		statusOut.resp, statusOut.err = fetcher.Fetch(ctx, "/frontend-api/getOfficialStatus", true)
	}()
	go func() {
		defer wg.Done()
		subOut.resp, subOut.err = fetcher.Fetch(ctx, "/frontend-api/getSubType", true)
	}()

	poster, canPost := fetcher.(JSONPoster)
	if canPost {
		wg.Add(1)
		go func() {
			defer wg.Done()
			carOut.resp, carOut.err = poster.PostJSON(ctx, "/frontend-api/carpage", []byte(`{"page":1,"size":200}`))
		}()
		if res.Evidence.HasFreeChatGPT {
			wg.Add(1)
			go func() {
				defer wg.Done()
				freeOut.resp, freeOut.err = poster.PostJSON(ctx, "/frontend-api/carpage?isPublicFleet=1", []byte(`{"page":1,"size":200}`))
			}()
		}
	}
	wg.Wait()

	if loginOut.err == nil {
		res.Evidence.HTTPStatusCodes = append(res.Evidence.HTTPStatusCodes, loginOut.resp.StatusCode)
		if loginOut.resp.Kind == KindOK && loginOut.resp.StatusCode == 200 {
			if obj, decErr := DecodeStrictJSONObject(loginOut.resp.Body); decErr == nil {
				parseLoginConfigPayload(obj, &res.Evidence)
			}
		}
	}
	if statusOut.err == nil {
		res.Evidence.HTTPStatusCodes = append(res.Evidence.HTTPStatusCodes, statusOut.resp.StatusCode)
		if statusOut.resp.Kind == KindOK && statusOut.resp.StatusCode == 200 {
			if obj, decErr := DecodeStrictJSONObject(statusOut.resp.Body); decErr == nil {
				parseOfficialStatusPayload(obj, &res.Evidence)
			}
		}
	}
	if subOut.err == nil && subOut.resp.Kind == KindOK && subOut.resp.StatusCode == 200 {
		res.Evidence.HTTPStatusCodes = append(res.Evidence.HTTPStatusCodes, subOut.resp.StatusCode)
		if obj, decErr := DecodeStrictJSONObject(subOut.resp.Body); decErr == nil {
			parseSubTypePayload(obj, &res.Evidence)
		}
	}
	if canPost {
		if carOut.err == nil && carOut.resp.Kind == KindOK && carOut.resp.StatusCode == 200 {
			res.Evidence.HTTPStatusCodes = append(res.Evidence.HTTPStatusCodes, carOut.resp.StatusCode)
			if obj, decErr := DecodeStrictJSONObject(carOut.resp.Body); decErr == nil {
				parseCarpagePayload(obj, &res.Evidence, false)
			}
		}
		if res.Evidence.HasFreeChatGPT && freeOut.err == nil && freeOut.resp.Kind == KindOK && freeOut.resp.StatusCode == 200 {
			res.Evidence.HTTPStatusCodes = append(res.Evidence.HTTPStatusCodes, freeOut.resp.StatusCode)
			if obj, decErr := DecodeStrictJSONObject(freeOut.resp.Body); decErr == nil {
				parseCarpagePayload(obj, &res.Evidence, true)
			}
		}
	}
	if ipProv, ok := fetcher.(OriginIPProvider); ok {
		res.Evidence.OriginIP = strings.TrimSpace(ipProv.NonCDNOriginIP())
	}
	return finalizeConfirmed(res)
}

func isUnrelatedJSON(obj map[string]any, body []byte) bool {
	if _, hasCode := obj["code"]; hasCode {
		return false
	}
	if _, hasData := obj["data"]; hasData {
		return false
	}
	return !hasTargetKeyword(body)
}

func hasTargetKeyword(body []byte) bool {
	sample := bytes.TrimSpace(body)
	if len(sample) > 4096 {
		sample = sample[:4096]
	}
	lower := strings.ToLower(string(sample))
	for _, token := range []string{"gpt", "share", "laike", "pastel", "frontend-api"} {
		if strings.Contains(lower, token) {
			return true
		}
	}
	return false
}

func hasNonJSONTargetMarker(body []byte) bool {
	sample := bytes.TrimSpace(body)
	if len(sample) > 4096 {
		sample = sample[:4096]
	}
	lower := strings.ToLower(string(sample))
	for _, token := range []string{"laike", "pastel", "frontend-api", "shareai", "xyhelper", "chatgpt-share", "carpage"} {
		if strings.Contains(lower, token) {
			return true
		}
	}
	return false
}

func shouldFastCircuit(body []byte) bool {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) > 0 && trimmed[0] == '{' {
		return false
	}
	return !hasNonJSONTargetMarker(trimmed)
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
	for _, key := range []string{
		"chatgptNotice", "claudeNotice", "grokNotice", "geminiNotice", "mjNotice",
		"insiteBuy", "isEnableMailRegister", "isEnabledQuickStart", "systemNotice",
		"vibeCodeNotice", "vibeCodingMenuName", "isBuyCrossChat", "isShowPastelUsageDetail",
		"isEnabledProCarList", "isEnableFreeChatgpt", "chatgptMenuName", "siteMenuConfig", "themeAuth",
	} {
		if _, ok := data[key]; ok {
			proprietaryKeys++
		}
	}
	if proprietaryKeys >= 2 {
		ev.MatchedSignals = append(ev.MatchedSignals, "api:getConfig:keys")
		matched = true
	}
	if siteName, ok := data["siteName"].(string); ok && strings.TrimSpace(siteName) != "" {
		ev.SiteName = strings.TrimSpace(siteName)
	}
	if asBool(data["isEnableRegister"]) || asBool(data["isEnableMailRegister"]) || asBool(data["isEnabledQuickStart"]) {
		ev.RegistrationOpen = true
	}
	if asBool(data["insiteBuy"]) || asBool(data["isEnabledPay"]) || asBool(data["isEnablePay"]) ||
		asBool(data["isEnabledChatBuySub"]) ||
		strings.TrimSpace(asString(data["payType"])) != "" ||
		strings.TrimSpace(asString(data["payssionMethod"])) != "" {
		ev.PaymentOpen = true
	}
	if faka, ok := data["fakaUrl"].(string); ok && strings.TrimSpace(faka) != "" {
		ev.HasFaka = true
		ev.FakaURL = strings.TrimSpace(faka)
		ev.MatchedSignals = appendUnique(ev.MatchedSignals, "api:getConfig:fakaUrl")
	}
	if asBool(data["isProxy"]) {
		ev.IsProxy = true
	}
	if tsk := strings.TrimSpace(asString(data["turnstileSiteKey"])); tsk != "" {
		ev.TurnstileSiteKey = tsk
	}
	if logo := normalizeCustomLogo(asString(data["siteLogo"])); logo != "" {
		ev.CustomLogoURL = logo
	}
	if nh := computeNoticeHash(data); nh != "" {
		ev.NoticeHash = nh
	}
	if asBool(data["isEnabledVoice"]) {
		ev.VoiceEnabled = true
	}
	if asBool(data["isAuth"]) {
		ev.HasChatGPT = true
		ev.AuthorizedProducts = appendUnique(ev.AuthorizedProducts, "chatgpt")
		ev.MatchedSignals = appendUnique(ev.MatchedSignals, "api:getConfig:chatgpt_auth")
	}
	if asBool(data["isEnableFreeChatgpt"]) {
		ev.HasFreeChatGPT = true
		ev.HasChatGPT = true
	}
	if asBool(data["isEnabledProCarList"]) {
		ev.ProCarListEnabled = true
		ev.MatchedSignals = appendUnique(ev.MatchedSignals, "api:getConfig:pro_car_list")
	}
	if asBool(data["isEnableChatgptWork"]) {
		ev.ChatGPTWorkEnabled = true
		ev.MatchedSignals = appendUnique(ev.MatchedSignals, "api:getConfig:chatgpt_work")
	}
	if asBool(data["isAuthCodex"]) || strings.TrimSpace(asString(data["codexClientUrl"])) != "" {
		ev.CodexEnabled = true
	}
	if asBool(data["isBuyCrossChat"]) {
		ev.CrossChatEnabled = true
		ev.MatchedSignals = appendUnique(ev.MatchedSignals, "api:getConfig:cross_chat")
	}
	if asBool(data["isChatGptFileBackup"]) {
		ev.FileBackupEnabled = true
	}
	if asBool(data["isShowChatgptUsage"]) {
		ev.ShowUsageEnabled = true
	}
	if asBool(data["isEnabledChatBuySub"]) {
		ev.ChatBuySubEnabled = true
	}
	for _, gnKey := range []string{"chatgptProName", "chatgptTeamName", "chatgptPlusName"} {
		if gn := strings.TrimSpace(asString(data[gnKey])); gn != "" {
			ev.ChatGPTCustomGroupNames = appendUnique(ev.ChatGPTCustomGroupNames, gn)
		}
	}
	productFlags := []struct {
		key  string
		name string
	}{
		{"isAuthClaude", "claude"},
		{"isAuthGemini", "gemini"},
		{"isAuthGrok", "grok"},
		{"isAuthMidjourney", "midjourney"},
		{"isAuthImageVideo", "imageVideo"},
		{"isAuthClaude2api", "claudecode"},
		{"isAuthCodex", "codex"},
	}
	for _, pf := range productFlags {
		if asBool(data[pf.key]) {
			ev.AuthorizedProducts = appendUnique(ev.AuthorizedProducts, pf.name)
		}
	}
	oauthFlags := []struct {
		key  string
		name string
	}{
		{"isEnableWechatLogin", "wechat"},
		{"isEnabledWechat", "wechat"},
		{"isEnableGitHubLogin", "github"},
		{"isEnableGoogleLogin", "google"},
		{"isEnableQQLogin", "qq"},
		{"isEnableLinuxDo", "linuxdo"},
		{"isEnableLinuxDoLogin", "linuxdo"},
		{"isEnableTelegramLogin", "telegram"},
	}
	for _, of := range oauthFlags {
		if asBool(data[of.key]) {
			ev.OAuthProviders = appendUnique(ev.OAuthProviders, of.name)
		}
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
	if ver, ok := data["backendVersion"].(string); ok && isFourteenDigitTimestamp(ver) {
		if ev.BackendVersion == "" {
			ev.BackendVersion = ver
		}
		ev.MatchedSignals = appendUnique(ev.MatchedSignals, "api:getLoginConfig:backendVersion")
		matched = true
	}
	if _, hasSiteLogo := data["siteLogo"]; hasSiteLogo {
		if _, hasWechat := data["isEnabledWechat"]; hasWechat {
			ev.MatchedSignals = append(ev.MatchedSignals, "api:getLoginConfig:fields")
			matched = true
		}
	}
	if ev.SiteName == "" {
		if siteName, ok := data["siteName"].(string); ok && strings.TrimSpace(siteName) != "" {
			ev.SiteName = strings.TrimSpace(siteName)
		}
	}
	if asBool(data["isProxy"]) {
		ev.IsProxy = true
	}
	if asBool(data["isEnableRegister"]) || asBool(data["isEnableMailRegister"]) || asBool(data["isEnabledQuickStart"]) {
		ev.RegistrationOpen = true
	}
	if ev.TurnstileSiteKey == "" {
		if tsk := strings.TrimSpace(asString(data["turnstileSiteKey"])); tsk != "" {
			ev.TurnstileSiteKey = tsk
		}
	}
	if ev.CustomLogoURL == "" {
		if logo := normalizeCustomLogo(asString(data["siteLogo"])); logo != "" {
			ev.CustomLogoURL = logo
		}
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
	if st := strings.TrimSpace(asString(data["chatgptStatus"])); st != "" {
		ev.ChatGPTStatus = st
	}
	ev.MatchedSignals = appendUnique(ev.MatchedSignals, "api:getOfficialStatus")
	return true
}

func parseSubTypePayload(obj map[string]any, ev *Evidence) {
	code, hasCode := asInt(obj["code"])
	if !hasCode {
		return
	}
	if code == -1 {
		ev.LoginRequired = true
		ev.MatchedSignals = appendUnique(ev.MatchedSignals, "api:getSubType:login_required")
		return
	}
	if code != 1 {
		return
	}
	items, ok := obj["data"].([]any)
	if !ok || len(items) == 0 {
		return
	}
	ev.PlansAvailable = true
	ev.PlanCount = len(items)
	ev.MatchedSignals = appendUnique(ev.MatchedSignals, "api:getSubType:available")
	planSigs := make([]string, 0, len(items))

	for _, rawItem := range items {
		plan, ok := rawItem.(map[string]any)
		if !ok {
			continue
		}
		// Skip hidden plans if explicitly marked isShow=0.
		if isShowVal, hasShow := plan["isShow"]; hasShow && !asBool(isShowVal) {
			continue
		}
		planHasChatGPT := false
		planHasPlus := false
		planHasPro := false
		detailHadChatGPT := false

		// 1. Parse structured per-service detail array (JSON string or already decoded array).
		details := parseSubTypeDetail(plan["detail"])
		if len(details) > 0 {
			for _, d := range details {
				svcName := strings.ToLower(strings.TrimSpace(asString(d["name"])))
				if svcName == "" {
					continue
				}
				if enVal, hasEn := d["isEnable"]; hasEn && !asBool(enVal) {
					continue
				}
				ev.AuthorizedProducts = appendUnique(ev.AuthorizedProducts, svcName)
				if svcName == "chatgpt" {
					planHasChatGPT = true
					detailHadChatGPT = true
					if asBool(d["isPlus"]) {
						planHasPlus = true
					}
					// Per jurieo/gpt-share-server schema: isMax on chatgpt denotes ChatGPT Pro.
					if asBool(d["isMax"]) || asBool(d["isPro"]) || asBool(d["isChatgptPro"]) {
						planHasPro = true
					}
					if bt := strings.ToLower(strings.TrimSpace(asString(d["billingType"]))); bt != "" {
						ev.ChatGPTBillingTypes = appendUnique(ev.ChatGPTBillingTypes, bt)
					}
					if ev.ChatGPTQuotaSummary == "" {
						lim, hasLim := asInt(d["limit"])
						per := strings.TrimSpace(asString(d["per"]))
						if hasLim && lim > 0 && per != "" {
							ev.ChatGPTQuotaSummary = fmt.Sprintf("%d/%s", lim, per)
						} else if hasLim && lim == 0 {
							ev.ChatGPTQuotaSummary = "不限次"
						}
					}
				}
			}
		}

		// 2. Fallback from top-level subType CSV + top-level isPlus/isMax flags.
		// When structured detail[] already declares the chatgpt service entry, trust detail[]
		// exclusively so stale legacy top-level flags (e.g. isChatgptPro=1 on Plus plans)
		// cannot misclassify a Plus plan as Pro.
		for _, tok := range strings.Split(asString(plan["subType"]), ",") {
			svcName := strings.ToLower(strings.TrimSpace(tok))
			if svcName == "" {
				continue
			}
			ev.AuthorizedProducts = appendUnique(ev.AuthorizedProducts, svcName)
			if svcName == "chatgpt" {
				planHasChatGPT = true
				if !detailHadChatGPT {
					if asBool(plan["isPlus"]) {
						planHasPlus = true
					}
					if asBool(plan["isMax"]) || asBool(plan["isPro"]) || asBool(plan["isChatgptPro"]) {
						planHasPro = true
					}
				}
			}
		}

		price, hasPrice := asFloat(plan["money"])
		validDays, _ := asInt(plan["validDays"])
		if planHasChatGPT {
			ev.HasChatGPT = true
			ev.ChatGPTPlanCount++
			ev.MatchedSignals = appendUnique(ev.MatchedSignals, "api:getSubType:chatgpt")
			if asBool(plan["isApi"]) {
				ev.ChatGPTAPIIncluded = true
				ev.MatchedSignals = appendUnique(ev.MatchedSignals, "api:getSubType:chatgpt_api")
			}
			if hasPrice && price > 0 && (ev.ChatGPTMinPrice == 0 || price < ev.ChatGPTMinPrice) {
				ev.ChatGPTMinPrice = price
			}
		}
		if planHasPlus {
			ev.HasChatGPTPlus = true
			ev.ChatGPTPlusPlanCount++
			ev.MatchedSignals = appendUnique(ev.MatchedSignals, "api:getSubType:chatgpt_plus")
			if !planHasPro && hasPrice && price > 0 && (ev.ChatGPTPlusMinPrice == 0 || price < ev.ChatGPTPlusMinPrice) {
				ev.ChatGPTPlusMinPrice = price
				ev.ChatGPTPlusMinDays = int(validDays)
			}
		}
		if planHasPro {
			ev.HasChatGPTPro = true
			ev.ChatGPTProPlanCount++
			ev.MatchedSignals = appendUnique(ev.MatchedSignals, "api:getSubType:chatgpt_pro")
			if hasPrice && price > 0 {
				if ev.ChatGPTProMinPrice == 0 || price < ev.ChatGPTProMinPrice {
					ev.ChatGPTProMinPrice = price
					ev.ChatGPTProMinDays = int(validDays)
				}
				// Compute cheapest daily price among short-term Pro plans (1..45 days),
				// excluding >45-day / annual / lifetime plans due to site-survival risk.
				if validDays >= 1 && validDays <= 45 {
					daily := price / float64(validDays)
					if ev.ChatGPTProDailyPrice == 0 || daily < ev.ChatGPTProDailyPrice {
						ev.ChatGPTProDailyPrice = daily
						ev.ChatGPTProDailyPlanDays = int(validDays)
					}
				}
			}
		}
		planID, _ := asInt(plan["id"])
		planSigs = append(planSigs, fmt.Sprintf("%d|%s|%.2f|%d|%s",
			planID, strings.TrimSpace(asString(plan["name"])), price, validDays, strings.TrimSpace(asString(plan["subType"]))))
	}
	if len(planSigs) > 0 {
		sort.Strings(planSigs)
		ev.PlanSetHash = sha256Hex([]byte(strings.Join(planSigs, "\n")))[:16]
	}
}

func parseSubTypeDetail(raw any) []map[string]any {
	var list []any
	switch v := raw.(type) {
	case string:
		trimmed := strings.TrimSpace(v)
		if trimmed == "" || !strings.HasPrefix(trimmed, "[") {
			return nil
		}
		dec := json.NewDecoder(strings.NewReader(trimmed))
		dec.UseNumber()
		if err := dec.Decode(&list); err != nil {
			return nil
		}
	case []any:
		list = v
	default:
		return nil
	}
	out := make([]map[string]any, 0, len(list))
	for _, item := range list {
		if m, ok := item.(map[string]any); ok {
			out = append(out, m)
		}
	}
	return out
}

func parseCarpagePayload(obj map[string]any, ev *Evidence, isPublicFleet bool) {
	code, hasCode := asInt(obj["code"])
	if !hasCode || code != 1 {
		return
	}
	data, ok := obj["data"].(map[string]any)
	if !ok {
		return
	}
	list, _ := data["list"].([]any)
	total := len(list)
	if pag, ok := data["pagination"].(map[string]any); ok {
		if t, ok := asInt(pag["total"]); ok && int(t) > total {
			total = int(t)
		}
	}
	if total == 0 && len(list) == 0 {
		return
	}
	if isPublicFleet {
		ev.ChatGPTFreeCarTotal = total
		ev.HasFreeChatGPT = true
		ev.HasChatGPT = true
		ev.MatchedSignals = appendUnique(ev.MatchedSignals, "api:carpage:free_fleet")
		return
	}
	ev.ChatGPTCarTotal = total
	ev.HasChatGPT = true
	ev.MatchedSignals = appendUnique(ev.MatchedSignals, "api:carpage:public")
	carIDs := make([]string, 0, len(list))
	for _, rawCar := range list {
		car, ok := rawCar.(map[string]any)
		if !ok {
			continue
		}
		if cid := strings.TrimSpace(asString(car["carID"])); cid != "" {
			carIDs = append(carIDs, cid)
		}
		online := true
		if statusVal, hasStatus := car["status"]; hasStatus && !asBool(statusVal) {
			online = false
		}
		if online {
			ev.ChatGPTCarOnline++
			if !isCarInCooldown(car) {
				ev.ChatGPTCarReady++
			}
		}
		desc := asString(car["desc"])
		color := strings.ToLower(strings.TrimSpace(asString(car["color"])))
		dayUsed, _ := asInt(car["dayUsedNums"])
		cnt, _ := asInt(car["count"])
		if strings.Contains(desc, "繁忙") || strings.Contains(desc, "满载") ||
			color == "warning" || color == "danger" || color == "red" || color == "orange" ||
			dayUsed > 0 || cnt > 0 {
			ev.ChatGPTCarBusy++
		}
		if asBool(car["isPro"]) || asBool(car["isChatgptPro"]) {
			ev.ChatGPTProCarCount++
			if online && !isCarInCooldown(car) {
				ev.ChatGPTProCarOnline++
				ev.HasChatGPTPro = true
			}
			if usageMap, hasUsage := car["usage"].(map[string]any); online && hasUsage && len(usageMap) > 0 {
				ev.ChatGPTProCarWithUsage++
			}
		}
		if asBool(car["isTeam"]) {
			ev.ChatGPTTeamCarCount++
		}
		if asBool(car["isPlus"]) {
			ev.ChatGPTPlusCarCount++
			ev.HasChatGPTPlus = true
		}
		if asBool(car["isWork"]) {
			ev.ChatGPTWorkCarCount++
		}
		if usage, ok := car["usage"].(map[string]any); ok {
			if dr, ok := usage["deep_research"].(map[string]any); ok {
				if rem, ok := asInt(dr["remaining"]); ok && rem > 0 {
					ev.ChatGPTDeepResearchCars++
				}
			}
			if ig, ok := usage["image_gen"].(map[string]any); ok {
				if rem, ok := asInt(ig["remaining"]); ok && rem > 0 {
					ev.ChatGPTImageGenCars++
				}
			}
			if cu, ok := usage["codex_usage"].(map[string]any); ok {
				if hasCodexRemaining(cu) {
					ev.ChatGPTCodexUsageCars++
				}
			}
		}
	}
	if ev.ChatGPTProCarCount > 0 {
		ev.MatchedSignals = appendUnique(ev.MatchedSignals, "api:carpage:chatgpt_pro")
	}
	if ev.ChatGPTDeepResearchCars > 0 {
		ev.MatchedSignals = appendUnique(ev.MatchedSignals, "api:carpage:deep_research")
	}
	if ev.ChatGPTImageGenCars > 0 {
		ev.MatchedSignals = appendUnique(ev.MatchedSignals, "api:carpage:image_gen")
	}
	if ev.ChatGPTCodexUsageCars > 0 {
		ev.MatchedSignals = appendUnique(ev.MatchedSignals, "api:carpage:codex_usage")
	}
	if len(carIDs) > 0 {
		sort.Strings(carIDs)
		ev.CarPoolHash = sha256Hex([]byte(strings.Join(carIDs, ",")))[:16]
	}
}

func normalizeCustomLogo(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	lower := strings.ToLower(s)
	switch lower {
	case "/laike/logo.svg", "/pastel/logo.svg", "/logo.svg", "/favicon.ico", "logo.svg":
		return ""
	}
	return s
}

func computeNoticeHash(data map[string]any) string {
	var parts []string
	for _, key := range []string{"chatgptNotice", "systemNotice", "loginNotice", "vibeCodeNotice"} {
		if v := strings.TrimSpace(asString(data[key])); v != "" {
			parts = append(parts, key+"="+v)
		}
	}
	joined := strings.Join(parts, "\n")
	if len([]rune(joined)) < 20 {
		return ""
	}
	return sha256Hex([]byte(joined))[:16]
}

func isCarInCooldown(car map[string]any) bool {
	for _, key := range []string{"clears_in", "team_clears_in", "clears_in_usage", "clears_in_pro", "clears_in_think"} {
		if v, ok := asInt(car[key]); ok && v > 0 {
			return true
		}
	}
	return false
}

func hasCodexRemaining(cu map[string]any) bool {
	for _, key := range []string{"primary_window", "secondary_window"} {
		if win, ok := cu[key].(map[string]any); ok {
			if used, ok := asFloat(win["used_percent"]); ok && used < 100 {
				return true
			}
		}
	}
	return false
}

func asFloat(v any) (float64, bool) {
	switch n := v.(type) {
	case json.Number:
		f, err := n.Float64()
		return f, err == nil
	case float64:
		return n, true
	case int:
		return float64(n), true
	case int64:
		return float64(n), true
	default:
		return 0, false
	}
}

func computeUsageProfile(ev *Evidence) {
	// 1. Strictly classify ChatGPT tier using verified Pro evidence only
	//    (ProCarListEnabled alone is a UI display toggle and never promotes to Pro).
	hasVerifiedProCar := ev.ChatGPTProCarOnline > 0
	hasVerifiedProPlan := ev.ChatGPTProPlanCount > 0
	switch {
	case hasVerifiedProCar && hasVerifiedProPlan:
		ev.ChatGPTTier = "Pro"
		ev.ProEvidence = "car+plan"
		ev.HasChatGPT = true
	case hasVerifiedProCar:
		ev.ChatGPTTier = "Pro"
		ev.ProEvidence = "car_online"
		ev.HasChatGPT = true
	case hasVerifiedProPlan:
		ev.ChatGPTTier = "Pro"
		ev.ProEvidence = "plan"
		ev.HasChatGPT = true
	case ev.ChatGPTProCarCount > 0:
		ev.ChatGPTTier = "ProOffline"
		ev.ProEvidence = "car_offline"
		ev.HasChatGPT = true
	case ev.HasChatGPTPlus || ev.ChatGPTPlusCarCount > 0 || ev.ChatGPTTeamCarCount > 0:
		ev.ChatGPTTier = "Plus"
		if ev.ProCarListEnabled {
			ev.ProEvidence = "switch_only"
		}
		ev.HasChatGPT = true
	case ev.HasChatGPT || ev.HasFreeChatGPT:
		ev.ChatGPTTier = "Standard"
		if ev.ProCarListEnabled {
			ev.ProEvidence = "switch_only"
		}
	default:
		ev.ChatGPTTier = "None"
	}

	// 2. Compute objective operational maturity / usage score (0..100).
	score := 0
	if ev.HasChatGPT {
		score += 15
	}
	if ev.HasChatGPTPlus {
		score += 10
	}
	if hasVerifiedProCar && hasVerifiedProPlan {
		score += 25
	} else if hasVerifiedProCar || hasVerifiedProPlan {
		score += 20
	} else if ev.ChatGPTProCarCount > 0 {
		score += 5
	}
	if ev.PlanCount >= 3 {
		score += 15
	} else if ev.PlanCount >= 1 {
		score += 8
	}
	if ev.PaymentOpen || ev.HasFaka {
		score += 10
	}
	if ev.RegistrationOpen {
		score += 5
	}
	if len(ev.AuthorizedProducts) >= 4 {
		score += 15
	} else if len(ev.AuthorizedProducts) >= 2 {
		score += 8
	}
	if len(ev.OAuthProviders) >= 2 {
		score += 5
	}
	if ev.ChatGPTCarTotal >= 10 {
		score += 5
	}
	if ev.CrossChatEnabled || ev.FileBackupEnabled || ev.VoiceEnabled {
		score += 5
	}
	if ev.ChatGPTWorkEnabled || ev.CodexEnabled || ev.ChatGPTAPIIncluded {
		score += 5
	}
	if ev.ChatGPTDeepResearchCars > 0 || ev.ChatGPTImageGenCars > 0 || ev.ChatGPTCodexUsageCars > 0 {
		score += 5
	}
	if score > 100 {
		score = 100
	}
	ev.UsageScore = score
	switch {
	case score >= 60:
		ev.UsageLevel = "High"
	case score >= 30:
		ev.UsageLevel = "Medium"
	default:
		ev.UsageLevel = "Low"
	}
}

func appendUnique(slice []string, item string) []string {
	for _, existing := range slice {
		if existing == item {
			return slice
		}
	}
	return append(slice, item)
}

func asString(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	return ""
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
