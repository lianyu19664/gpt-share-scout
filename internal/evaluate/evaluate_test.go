package evaluate

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"
)

type mockFetcher struct {
	responses map[string]FetchResponse
	errs      map[string]error
	calls     []string
}

func (m *mockFetcher) Fetch(_ context.Context, path string, _ bool) (FetchResponse, error) {
	m.calls = append(m.calls, path)
	if err, ok := m.errs[path]; ok {
		return FetchResponse{}, err
	}
	if resp, ok := m.responses[path]; ok {
		return resp, nil
	}
	return FetchResponse{StatusCode: 404, Kind: KindOK, Body: []byte("not found")}, nil
}

func TestDecodeStrictJSONObjectRejectsDuplicates(t *testing.T) {
	if _, err := DecodeStrictJSONObject([]byte(`{"code":1,"code":2}`)); err == nil {
		t.Fatal("expected duplicate top-level key error")
	}
	if _, err := DecodeStrictJSONObject([]byte(`{"data":{"a":1,"a":2}}`)); err == nil {
		t.Fatal("expected duplicate nested key error")
	}
	obj, err := DecodeStrictJSONObject([]byte(`{"code":1,"data":{"backendVersion":"20261127140856"}}`))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if code, ok := asInt(obj["code"]); !ok || code != 1 {
		t.Fatalf("unexpected code: %v %v", code, ok)
	}
}

func TestEvaluatePublicPurchaseCandidate(t *testing.T) {
	f := &mockFetcher{
		responses: map[string]FetchResponse{
			"/frontend-api/getConfig": {
				StatusCode: 200,
				Kind:       KindOK,
				Body:       []byte(`{"code":1,"data":{"backendVersion":"20261127140856","chatgptNotice":"ok","claudeNotice":"ok","insiteBuy":true}}`),
			},
			"/frontend-api/getLoginConfig": {
				StatusCode: 200,
				Kind:       KindOK,
				Body:       []byte(`{"code":1,"data":{"theme":"laike","siteLogo":"/laike/logo.svg","isEnabledWechat":false}}`),
			},
			"/frontend-api/getOfficialStatus": {
				StatusCode: 200,
				Kind:       KindOK,
				Body:       []byte(`{"code":1,"data":{"chatgptStatus":"正常运行","claudeStatus":"正常运行","claudeCodeStatus":"部分故障","grokStatus":"正常运行"}}`),
			},
			"/frontend-api/getSubType": {
				StatusCode: 200,
				Kind:       KindOK,
				Body:       []byte(`{"code":1,"data":[{"id":1,"subType":"claudecode","money":39}]}`),
			},
		},
	}

	res, err := Evaluate(context.Background(), f, "shop.example.com", "https://shop.example.com")
	if err != nil {
		t.Fatalf("Evaluate returned error: %v", err)
	}
	if res.Verdict != VerdictPublicPurchaseCandidate {
		t.Fatalf("got verdict %s, want %s", res.Verdict, VerdictPublicPurchaseCandidate)
	}
	if res.Evidence.BackendVersion != "20261127140856" || res.Evidence.Theme != "laike" || !res.Evidence.PlansAvailable {
		t.Fatalf("unexpected evidence: %+v", res.Evidence)
	}
}

func TestEvaluateNeedsReviewWhenLoginRequired(t *testing.T) {
	f := &mockFetcher{
		responses: map[string]FetchResponse{
			"/frontend-api/getConfig": {
				StatusCode: 200,
				Kind:       KindOK,
				Body:       []byte(`{"code":1,"data":{"backendVersion":"20261127140856","chatgptNotice":"hi","claudeNotice":"hi"}}`),
			},
			"/frontend-api/getLoginConfig": {
				StatusCode: 200,
				Kind:       KindOK,
				Body:       []byte(`{"code":1,"data":{"theme":"user-new"}}`),
			},
			"/frontend-api/getOfficialStatus": {
				StatusCode: 200,
				Kind:       KindOK,
				Body:       []byte(`{"code":1,"data":{"chatgptStatus":"正常运行","claudeStatus":"正常运行","claudeCodeStatus":"正常运行","grokStatus":"故障"}}`),
			},
			"/frontend-api/getSubType": {
				StatusCode: 200,
				Kind:       KindOK,
				Body:       []byte(`{"code":-1,"msg":"认证失败，请登陆"}`),
			},
		},
	}

	res, err := Evaluate(context.Background(), f, "members.example.com", "https://members.example.com")
	if err != nil {
		t.Fatalf("Evaluate returned error: %v", err)
	}
	if res.Verdict != VerdictNeedsReview {
		t.Fatalf("got verdict %s, want %s", res.Verdict, VerdictNeedsReview)
	}
	if !res.Evidence.LoginRequired {
		t.Fatalf("expected LoginRequired=true, got %+v", res.Evidence)
	}
}

func TestEvaluateFastCircuitSPAHTMLAsUnknown(t *testing.T) {
	f := &mockFetcher{
		responses: map[string]FetchResponse{
			"/frontend-api/getConfig": {
				StatusCode: 200,
				Kind:       KindOK,
				Body:       []byte(`<!doctype html><html><body>Welcome to random blog</body></html>`),
			},
		},
	}

	res, err := Evaluate(context.Background(), f, "blog.example.com", "https://blog.example.com")
	if err != nil {
		t.Fatalf("Evaluate returned error: %v", err)
	}
	if res.Verdict != VerdictUnknown {
		t.Fatalf("got verdict %s, want %s", res.Verdict, VerdictUnknown)
	}
	if len(f.calls) != 1 {
		t.Fatalf("expected fast circuit after 1 call, got %v", f.calls)
	}
}

func TestEvaluateStopsImmediatelyOnWAFChallenge(t *testing.T) {
	f := &mockFetcher{
		responses: map[string]FetchResponse{
			"/frontend-api/getConfig": {
				StatusCode: 403,
				Kind:       KindWAFChallenge,
				Reason:     "cloudflare_challenge",
				Body:       []byte(`<html><title>Just a moment...</title></html>`),
			},
		},
	}

	res, err := Evaluate(context.Background(), f, "cf.example.com", "https://cf.example.com")
	if err != nil {
		t.Fatalf("Evaluate returned error: %v", err)
	}
	if res.Verdict != VerdictWAF || res.Reason != "cloudflare_challenge" {
		t.Fatalf("got verdict=%s reason=%s, want WAF/cloudflare_challenge", res.Verdict, res.Reason)
	}
	if len(f.calls) != 1 {
		t.Fatalf("expected immediate stop on WAF challenge, got calls %v", f.calls)
	}
}

func TestEvaluateNonWAF403AsBlocked(t *testing.T) {
	f := &mockFetcher{
		responses: map[string]FetchResponse{
			"/frontend-api/getConfig":         {StatusCode: 403, Kind: KindOK, Body: []byte("Forbidden")},
			"/frontend-api/getLoginConfig":    {StatusCode: 403, Kind: KindOK, Body: []byte("Forbidden")},
			"/laike/index.html":               {StatusCode: 403, Kind: KindOK, Body: []byte("Forbidden")},
			"/laike/logo.svg":                 {StatusCode: 403, Kind: KindOK, Body: []byte("Forbidden")},
			"/list.js":                        {StatusCode: 403, Kind: KindOK, Body: []byte("Forbidden")},
			"/frontend-api/getOfficialStatus": {StatusCode: 403, Kind: KindOK, Body: []byte("Forbidden")},
		},
	}

	res, err := Evaluate(context.Background(), f, "blocked.example.com", "https://blocked.example.com")
	if err != nil {
		t.Fatalf("Evaluate returned error: %v", err)
	}
	if res.Verdict != VerdictBlocked {
		t.Fatalf("got verdict %s, want %s", res.Verdict, VerdictBlocked)
	}
}

func TestEvaluateCrossVersionStaticFallback(t *testing.T) {
	f := &mockFetcher{
		responses: map[string]FetchResponse{
			"/frontend-api/getConfig": {StatusCode: 401, Kind: KindOK, Body: []byte("auth required")},
			"/laike/index.html": {
				StatusCode: 200,
				Kind:       KindOK,
				Body:       []byte(`<script>localStorage.getItem('laike_theme')</script><script src="/laike/assets/NEW_HASH.js"></script>`),
			},
			"/frontend-api/getSubType": {
				StatusCode: 200,
				Kind:       KindOK,
				Body:       []byte(`{"code":-1,"msg":"认证失败，请登陆"}`),
			},
		},
	}

	res, err := Evaluate(context.Background(), f, "newver.example.com", "https://newver.example.com")
	if err != nil {
		t.Fatalf("Evaluate returned error: %v", err)
	}
	if res.Verdict != VerdictNeedsReview {
		t.Fatalf("got verdict %s, want %s", res.Verdict, VerdictNeedsReview)
	}
}

func TestEvaluateTransientRateLimitReturnsTransientError(t *testing.T) {
	f := &mockFetcher{
		responses: map[string]FetchResponse{
			"/frontend-api/getConfig": {
				StatusCode: 429,
				Kind:       KindRateLimited,
				Reason:     "http_429",
				RetryAfter: 10 * time.Second,
			},
		},
	}

	_, err := Evaluate(context.Background(), f, "rl.example.com", "https://rl.example.com")
	var tErr *TransientError
	if !errors.As(err, &tErr) || tErr.RetryAfter != 10*time.Second {
		t.Fatalf("expected TransientError with 10s RetryAfter, got %v", err)
	}
}

type mockPosterFetcher struct {
	mockFetcher
	postResponses map[string]FetchResponse
}

func (m *mockPosterFetcher) PostJSON(_ context.Context, path string, _ []byte) (FetchResponse, error) {
	m.calls = append(m.calls, "POST "+path)
	if resp, ok := m.postResponses[path]; ok {
		return resp, nil
	}
	return FetchResponse{StatusCode: 404, Kind: KindOK, Body: []byte("not found")}, nil
}

func TestEvaluateChatGPTProAndUsageProfile(t *testing.T) {
	f := &mockPosterFetcher{
		mockFetcher: mockFetcher{
			responses: map[string]FetchResponse{
				"/frontend-api/getConfig": {
					StatusCode: 200,
					Kind:       KindOK,
					Body:       []byte(`{"code":1,"data":{"backendVersion":"20261127140856","siteName":"ProShare","isAuth":true,"isEnabledProCarList":true,"isAuthClaude":true,"isAuthGemini":true,"isAuthGrok":true,"insiteBuy":true,"isEnableRegister":true,"isEnableWechatLogin":true,"isEnableGitHubLogin":true}}`),
				},
				"/frontend-api/getLoginConfig": {
					StatusCode: 200,
					Kind:       KindOK,
					Body:       []byte(`{"code":1,"data":{"theme":"/laike/","siteLogo":"/laike/logo.svg","isEnabledWechat":true}}`),
				},
				"/frontend-api/getOfficialStatus": {
					StatusCode: 200,
					Kind:       KindOK,
					Body:       []byte(`{"code":1,"data":{"chatgptStatus":"正常运行","claudeStatus":"正常运行","claudeCodeStatus":"正常运行","grokStatus":"正常运行"}}`),
				},
				"/frontend-api/getSubType": {
					StatusCode: 200,
					Kind:       KindOK,
					Body:       []byte(`{"code":1,"data":[{"id":1,"name":"Plus月卡","subType":"chatgpt","isShow":1,"detail":"[{\"name\":\"chatgpt\",\"isPlus\":1,\"isMax\":0,\"isEnable\":1}]"},{"id":2,"name":"Pro至尊卡","subType":"chatgpt,claude","isShow":1,"detail":"[{\"name\":\"chatgpt\",\"isPlus\":1,\"isMax\":1,\"isEnable\":1},{\"name\":\"claude\",\"isPlus\":1,\"isMax\":1,\"isEnable\":1}]"},{"id":3,"name":"Claude卡","subType":"claude","isShow":1,"detail":"[{\"name\":\"claude\",\"isPlus\":1,\"isMax\":0,\"isEnable\":1}]"}]}`),
				},
			},
		},
		postResponses: map[string]FetchResponse{
			"/frontend-api/carpage": {
				StatusCode: 200,
				Kind:       KindOK,
				Body:       []byte(`{"code":1,"data":{"pagination":{"total":12},"list":[{"carID":"pro1","isPro":1,"isPlus":1,"status":1},{"carID":"plus1","isPro":0,"isPlus":1,"isTeam":1,"status":1},{"carID":"off1","isPro":0,"isPlus":1,"status":0}]}}`),
			},
		},
	}

	res, err := Evaluate(context.Background(), f, "pro.example.ai", "ct")
	if err != nil {
		t.Fatalf("Evaluate failed: %v", err)
	}
	if res.Verdict != VerdictPublicPurchaseCandidate {
		t.Fatalf("verdict = %s, want PublicPurchaseCandidate", res.Verdict)
	}
	ev := res.Evidence
	if !ev.HasChatGPT || !ev.HasChatGPTPlus || !ev.HasChatGPTPro {
		t.Fatalf("expected ChatGPT + Plus + Pro true, got %+v", ev)
	}
	if ev.ChatGPTTier != "Pro" {
		t.Fatalf("ChatGPTTier = %q, want Pro", ev.ChatGPTTier)
	}
	if ev.ChatGPTPlanCount != 2 || ev.ChatGPTProPlanCount != 1 || ev.ChatGPTPlusPlanCount != 2 {
		t.Fatalf("unexpected plan counts: total=%d plus=%d pro=%d", ev.ChatGPTPlanCount, ev.ChatGPTPlusPlanCount, ev.ChatGPTProPlanCount)
	}
	if ev.ChatGPTCarTotal != 12 || ev.ChatGPTCarOnline != 2 || ev.ChatGPTProCarCount != 1 || ev.ChatGPTTeamCarCount != 1 {
		t.Fatalf("unexpected car counts: %+v", ev)
	}
	if ev.UsageLevel != "High" || ev.UsageScore < 60 {
		t.Fatalf("expected High usage level, got %s (%d)", ev.UsageLevel, ev.UsageScore)
	}
}

func TestEvaluateChatGPTPlusOnlyAndClaudeOnly(t *testing.T) {
	plusOnly := &mockFetcher{
		responses: map[string]FetchResponse{
			"/frontend-api/getConfig": {
				StatusCode: 200,
				Kind:       KindOK,
				Body:       []byte(`{"code":1,"data":{"backendVersion":"20261127140856","isAuth":true,"isEnabledProCarList":false,"insiteBuy":true}}`),
			},
			"/frontend-api/getLoginConfig": {
				StatusCode: 200,
				Kind:       KindOK,
				Body:       []byte(`{"code":1,"data":{"theme":"/pastel/","siteLogo":"/logo.svg","isEnabledWechat":false}}`),
			},
			"/frontend-api/getOfficialStatus": {
				StatusCode: 200,
				Kind:       KindOK,
				Body:       []byte(`{"code":1,"data":{"chatgptStatus":"正常运行","claudeStatus":"正常运行","claudeCodeStatus":"正常运行","grokStatus":"正常运行"}}`),
			},
			"/frontend-api/getSubType": {
				StatusCode: 200,
				Kind:       KindOK,
				Body:       []byte(`{"code":1,"data":[{"id":1,"name":"Plus月卡","subType":"chatgpt","detail":"[{\"name\":\"chatgpt\",\"isPlus\":1,\"isMax\":0}]"}]}`),
			},
		},
	}
	resPlus, err := Evaluate(context.Background(), plusOnly, "plus.example.ai", "ct")
	if err != nil {
		t.Fatalf("Evaluate plusOnly failed: %v", err)
	}
	if resPlus.Evidence.ChatGPTTier != "Plus" || resPlus.Evidence.HasChatGPTPro {
		t.Fatalf("expected Plus-only tier, got tier=%q hasPro=%v", resPlus.Evidence.ChatGPTTier, resPlus.Evidence.HasChatGPTPro)
	}

	claudeOnly := &mockFetcher{
		responses: map[string]FetchResponse{
			"/frontend-api/getConfig": {
				StatusCode: 200,
				Kind:       KindOK,
				Body:       []byte(`{"code":1,"data":{"backendVersion":"20261127140856","isAuth":false,"isAuthClaude":true,"insiteBuy":true}}`),
			},
			"/frontend-api/getLoginConfig": {
				StatusCode: 200,
				Kind:       KindOK,
				Body:       []byte(`{"code":1,"data":{"theme":"/pastel/","siteLogo":"/logo.svg","isEnabledWechat":false}}`),
			},
			"/frontend-api/getOfficialStatus": {
				StatusCode: 200,
				Kind:       KindOK,
				Body:       []byte(`{"code":1,"data":{"chatgptStatus":"正常运行","claudeStatus":"正常运行","claudeCodeStatus":"正常运行","grokStatus":"正常运行"}}`),
			},
			"/frontend-api/getSubType": {
				StatusCode: 200,
				Kind:       KindOK,
				Body:       []byte(`{"code":1,"data":[{"id":1,"name":"Claude Pro","subType":"claude","detail":"[{\"name\":\"claude\",\"isPlus\":1,\"isMax\":1}]"}]}`),
			},
		},
	}
	resClaude, err := Evaluate(context.Background(), claudeOnly, "claude.example.ai", "ct")
	if err != nil {
		t.Fatalf("Evaluate claudeOnly failed: %v", err)
	}
	if resClaude.Evidence.HasChatGPT || resClaude.Evidence.ChatGPTTier != "None" {
		t.Fatalf("expected no ChatGPT, got has=%v tier=%q", resClaude.Evidence.HasChatGPT, resClaude.Evidence.ChatGPTTier)
	}
}

func TestEvaluateChatGPTDeepFeaturesV091(t *testing.T) {
	f := &mockPosterFetcher{
		mockFetcher: mockFetcher{
			responses: map[string]FetchResponse{
				"/frontend-api/getConfig": {
					StatusCode: 200,
					Kind:       KindOK,
					Body:       []byte(`{"code":1,"data":{"backendVersion":"20261127140856","isAuth":true,"isEnableFreeChatgpt":true,"isEnabledProCarList":true,"isEnableChatgptWork":true,"isAuthCodex":true,"isBuyCrossChat":true,"isChatGptFileBackup":true,"isShowChatgptUsage":true,"isEnabledChatBuySub":true,"chatgptProName":"至尊Pro池","insiteBuy":true}}`),
				},
				"/frontend-api/getLoginConfig": {
					StatusCode: 200,
					Kind:       KindOK,
					Body:       []byte(`{"code":1,"data":{"theme":"/laike/","siteLogo":"/laike/logo.svg","isEnabledWechat":false}}`),
				},
				"/frontend-api/getOfficialStatus": {
					StatusCode: 200,
					Kind:       KindOK,
					Body:       []byte(`{"code":1,"data":{"chatgptStatus":"正常运行","claudeStatus":"正常运行","claudeCodeStatus":"正常运行","grokStatus":"正常运行"}}`),
				},
				"/frontend-api/getSubType": {
					StatusCode: 200,
					Kind:       KindOK,
					Body:       []byte(`{"code":1,"data":[{"id":1,"name":"Pro月卡","money":99.5,"validDays":30,"subType":"chatgpt","isApi":1,"detail":"[{\"name\":\"chatgpt\",\"isPlus\":1,\"isMax\":1,\"limit\":80,\"per\":\"3h\",\"billingType\":\"count\"}]"}]}`),
				},
			},
		},
		postResponses: map[string]FetchResponse{
			"/frontend-api/carpage": {
				StatusCode: 200,
				Kind:       KindOK,
				Body:       []byte(`{"code":1,"data":{"pagination":{"total":2},"list":[{"carID":"c1","isPro":1,"isPlus":1,"isWork":1,"status":1,"desc":"繁忙","dayUsedNums":42,"usage":{"deep_research":{"remaining":8},"image_gen":{"remaining":20},"codex_usage":{"primary_window":{"used_percent":35}}}},{"carID":"c2","isPlus":1,"status":1,"clears_in":120}]}}`),
			},
			"/frontend-api/carpage?isPublicFleet=1": {
				StatusCode: 200,
				Kind:       KindOK,
				Body:       []byte(`{"code":1,"data":{"pagination":{"total":4},"list":[{"carID":"f1","status":1}]}}`),
			},
		},
	}

	res, err := Evaluate(context.Background(), f, "deep.example.ai", "ct")
	if err != nil {
		t.Fatalf("Evaluate failed: %v", err)
	}
	ev := res.Evidence
	if ev.ChatGPTStatus != "正常运行" || !ev.ChatGPTWorkEnabled || !ev.CodexEnabled || !ev.CrossChatEnabled || !ev.FileBackupEnabled {
		t.Fatalf("missing config/status flags: %+v", ev)
	}
	if !ev.ChatGPTAPIIncluded || ev.ChatGPTMinPrice != 99.5 || ev.ChatGPTProMinPrice != 99.5 || ev.ChatGPTQuotaSummary != "80/3h" {
		t.Fatalf("unexpected subtype metrics: api=%v min=%v proMin=%v quota=%q", ev.ChatGPTAPIIncluded, ev.ChatGPTMinPrice, ev.ChatGPTProMinPrice, ev.ChatGPTQuotaSummary)
	}
	if ev.ChatGPTCarReady != 1 || ev.ChatGPTCarBusy != 1 || ev.ChatGPTWorkCarCount != 1 || ev.ChatGPTFreeCarTotal != 4 {
		t.Fatalf("unexpected car metrics: ready=%d busy=%d work=%d free=%d", ev.ChatGPTCarReady, ev.ChatGPTCarBusy, ev.ChatGPTWorkCarCount, ev.ChatGPTFreeCarTotal)
	}
	if ev.ChatGPTDeepResearchCars != 1 || ev.ChatGPTImageGenCars != 1 || ev.ChatGPTCodexUsageCars != 1 {
		t.Fatalf("unexpected usage capability cars: dr=%d ig=%d codex=%d", ev.ChatGPTDeepResearchCars, ev.ChatGPTImageGenCars, ev.ChatGPTCodexUsageCars)
	}
}

func TestEvaluateSwitchOnlyNotFalsePro(t *testing.T) {
	f := &mockPosterFetcher{
		mockFetcher: mockFetcher{
			responses: map[string]FetchResponse{
				"/frontend-api/getConfig": {
					StatusCode: 200,
					Kind:       KindOK,
					Body:       []byte(`{"code":1,"data":{"backendVersion":"20261127140856","isAuth":true,"isEnabledProCarList":true,"insiteBuy":true}}`),
				},
				"/frontend-api/getLoginConfig": {
					StatusCode: 200,
					Kind:       KindOK,
					Body:       []byte(`{"code":1,"data":{"theme":"/laike/","siteLogo":"/laike/logo.svg","isEnabledWechat":false}}`),
				},
				"/frontend-api/getOfficialStatus": {
					StatusCode: 200,
					Kind:       KindOK,
					Body:       []byte(`{"code":1,"data":{"chatgptStatus":"正常运行","claudeStatus":"正常运行","claudeCodeStatus":"正常运行","grokStatus":"正常运行"}}`),
				},
				"/frontend-api/getSubType": {
					StatusCode: 200,
					Kind:       KindOK,
					Body:       []byte(`{"code":1,"data":[{"id":1,"name":"Plus体验卡","money":10,"validDays":7,"subType":"chatgpt","detail":"[{\"name\":\"chatgpt\",\"isPlus\":1,\"isMax\":0}]"}]}`),
				},
			},
		},
		postResponses: map[string]FetchResponse{
			"/frontend-api/carpage": {
				StatusCode: 200,
				Kind:       KindOK,
				Body:       []byte(`{"code":1,"data":{"pagination":{"total":2},"list":[{"carID":"p1","isPro":0,"isPlus":1,"status":1},{"carID":"p2","isPro":0,"isPlus":1,"status":1}]}}`),
			},
		},
	}

	res, err := Evaluate(context.Background(), f, "plus-with-switch.example.ai", "ct")
	if err != nil {
		t.Fatalf("Evaluate failed: %v", err)
	}
	ev := res.Evidence
	if ev.ChatGPTTier != "Plus" {
		t.Fatalf("ChatGPTTier = %q, want Plus (must not false-promote switch-only to Pro)", ev.ChatGPTTier)
	}
	if ev.ProEvidence != "switch_only" {
		t.Fatalf("ProEvidence = %q, want switch_only", ev.ProEvidence)
	}
	if ev.ChatGPTPlusMinPrice != 10 || ev.ChatGPTPlusMinDays != 7 || ev.ChatGPTProMinPrice != 0 {
		t.Fatalf("unexpected pricing split: plus=%v/%dd pro=%v", ev.ChatGPTPlusMinPrice, ev.ChatGPTPlusMinDays, ev.ChatGPTProMinPrice)
	}
}

func TestEvaluateProDailyPriceLeq45Days(t *testing.T) {
	f := &mockFetcher{
		responses: map[string]FetchResponse{
			"/frontend-api/getConfig": {
				StatusCode: 200,
				Kind:       KindOK,
				Body:       []byte(`{"code":1,"data":{"backendVersion":"20261127140856","isAuth":true,"insiteBuy":true}}`),
			},
			"/frontend-api/getLoginConfig": {
				StatusCode: 200,
				Kind:       KindOK,
				Body:       []byte(`{"code":1,"data":{"theme":"/laike/","siteLogo":"/laike/logo.svg","isEnabledWechat":false}}`),
			},
			"/frontend-api/getOfficialStatus": {
				StatusCode: 200,
				Kind:       KindOK,
				Body:       []byte(`{"code":1,"data":{"chatgptStatus":"正常运行","claudeStatus":"正常运行","claudeCodeStatus":"正常运行","grokStatus":"正常运行"}}`),
			},
			"/frontend-api/getSubType": {
				StatusCode: 200,
				Kind:       KindOK,
				Body:       []byte(`{"code":1,"data":[{"id":1,"name":"Pro日卡","money":9.9,"validDays":1,"subType":"chatgpt","detail":"[{\"name\":\"chatgpt\",\"isPlus\":1,\"isMax\":1}]"},{"id":2,"name":"Pro月卡","money":90,"validDays":30,"subType":"chatgpt","detail":"[{\"name\":\"chatgpt\",\"isPlus\":1,\"isMax\":1}]"},{"id":3,"name":"Pro永久卡","money":299,"validDays":9999,"subType":"chatgpt","detail":"[{\"name\":\"chatgpt\",\"isPlus\":1,\"isMax\":1}]"}]}`),
			},
		},
	}
	res, err := Evaluate(context.Background(), f, "daily.example.ai", "ct")
	if err != nil {
		t.Fatalf("Evaluate failed: %v", err)
	}
	ev := res.Evidence
	if ev.ChatGPTProMinPrice != 9.9 || ev.ChatGPTProMinDays != 1 {
		t.Fatalf("expected cheapest Pro 9.9/1d, got %v/%dd", ev.ChatGPTProMinPrice, ev.ChatGPTProMinDays)
	}
	if ev.ChatGPTProDailyPrice != 3.0 || ev.ChatGPTProDailyPlanDays != 30 {
		t.Fatalf("expected Pro daily price 3.0 from 30d plan (ignoring 9999d), got %v (%dd)", ev.ChatGPTProDailyPrice, ev.ChatGPTProDailyPlanDays)
	}
}

type mockOriginIPFetcher struct {
	mockPosterFetcher
	originIP string
}

func (m *mockOriginIPFetcher) NonCDNOriginIP() string { return m.originIP }

func TestEvaluateSameBackendFingerprints(t *testing.T) {
	f := &mockOriginIPFetcher{
		mockPosterFetcher: mockPosterFetcher{
			mockFetcher: mockFetcher{
				responses: map[string]FetchResponse{
					"/frontend-api/getConfig": {
						StatusCode: 200,
						Kind:       KindOK,
						Body:       []byte(`{"code":1,"data":{"backendVersion":"20261127140856","isAuth":true,"isProxy":true,"turnstileSiteKey":"0x4AAAAAAA_TESTKEY","fakaUrl":"https://shop.example.com/buy","siteLogo":"https://oss.example.com/brand/logo.png","chatgptNotice":"欢迎加入官方交流群 123456789 获取最新镜像地址","insiteBuy":true}}`),
					},
					"/frontend-api/getLoginConfig": {
						StatusCode: 200,
						Kind:       KindOK,
						Body:       []byte(`{"code":1,"data":{"theme":"/laike/","siteLogo":"/laike/logo.svg","isEnabledWechat":false}}`),
					},
					"/frontend-api/getOfficialStatus": {
						StatusCode: 200,
						Kind:       KindOK,
						Body:       []byte(`{"code":1,"data":{"chatgptStatus":"正常运行","claudeStatus":"正常运行","claudeCodeStatus":"正常运行","grokStatus":"正常运行"}}`),
					},
					"/frontend-api/getSubType": {
						StatusCode: 200,
						Kind:       KindOK,
						Body:       []byte(`{"code":1,"data":[{"id":1,"name":"Pro月卡","money":80,"validDays":30,"subType":"chatgpt","detail":"[{\"name\":\"chatgpt\",\"isPlus\":1,\"isMax\":1}]"}]}`),
					},
				},
			},
			postResponses: map[string]FetchResponse{
				"/frontend-api/carpage": {
					StatusCode: 200,
					Kind:       KindOK,
					Body:       []byte(`{"code":1,"data":{"pagination":{"total":2},"list":[{"carID":"car_b","isPro":1,"status":1},{"carID":"car_a","isPlus":1,"status":1}]}}`),
				},
			},
		},
		originIP: "43.132.10.20",
	}

	res, err := Evaluate(context.Background(), f, "mirror1.example.ai", "ct")
	if err != nil {
		t.Fatalf("Evaluate failed: %v", err)
	}
	ev := res.Evidence
	if !ev.IsProxy || ev.OriginIP != "43.132.10.20" || ev.TurnstileSiteKey != "0x4AAAAAAA_TESTKEY" || ev.FakaURL != "https://shop.example.com/buy" {
		t.Fatalf("missing backend attribution fields: %+v", ev)
	}
	if ev.CustomLogoURL != "https://oss.example.com/brand/logo.png" || ev.NoticeHash == "" || ev.PlanSetHash == "" || ev.CarPoolHash == "" {
		t.Fatalf("missing hashes/logo: logo=%q notice=%q plan=%q car=%q", ev.CustomLogoURL, ev.NoticeHash, ev.PlanSetHash, ev.CarPoolHash)
	}
}

func TestEvaluateFastCircuitUnrelatedJSONAndDouble403(t *testing.T) {
	fJSON := &mockFetcher{
		responses: map[string]FetchResponse{
			"/frontend-api/getConfig": {StatusCode: 200, Kind: KindOK, Body: []byte(`{"status":"healthy","uptime":12345}`)},
		},
	}
	res, err := Evaluate(context.Background(), fJSON, "api.unrelated.example", "https://api.unrelated.example")
	if err != nil {
		t.Fatalf("Evaluate returned error: %v", err)
	}
	if res.Verdict != VerdictUnknown || res.Reason != "negative_fast_circuit_json" {
		t.Fatalf("got (%s, %s), want (Unknown, negative_fast_circuit_json)", res.Verdict, res.Reason)
	}
	if len(fJSON.calls) != 1 {
		t.Fatalf("expected 1 call on unrelated JSON fast-circuit, got %v", fJSON.calls)
	}

	f403 := &mockFetcher{
		responses: map[string]FetchResponse{
			"/frontend-api/getConfig":      {StatusCode: 403, Kind: KindOK, Body: []byte("Forbidden")},
			"/frontend-api/getLoginConfig": {StatusCode: 403, Kind: KindOK, Body: []byte("Forbidden")},
		},
	}
	res403, err := Evaluate(context.Background(), f403, "blocked2.example", "https://blocked2.example")
	if err != nil {
		t.Fatalf("Evaluate 403 returned error: %v", err)
	}
	if res403.Verdict != VerdictBlocked {
		t.Fatalf("got verdict %s, want Blocked", res403.Verdict)
	}
	if len(f403.calls) != 2 {
		t.Fatalf("expected early Blocked stop after 2 calls, got %v", f403.calls)
	}
}

type concurrentMockFetcher struct {
	mu        sync.Mutex
	responses map[string]FetchResponse
	calls     []string
}

func (c *concurrentMockFetcher) SupportsConcurrentFetch() bool { return true }

func (c *concurrentMockFetcher) Fetch(_ context.Context, path string, _ bool) (FetchResponse, error) {
	c.mu.Lock()
	c.calls = append(c.calls, path)
	resp, ok := c.responses[path]
	c.mu.Unlock()
	if ok {
		return resp, nil
	}
	return FetchResponse{StatusCode: 404, Kind: KindOK, Body: []byte("not found")}, nil
}

func (c *concurrentMockFetcher) PostJSON(ctx context.Context, path string, _ []byte) (FetchResponse, error) {
	return c.Fetch(ctx, path, true)
}

func TestEvaluateConcurrentConfirmedEnrichment(t *testing.T) {
	f := &concurrentMockFetcher{
		responses: map[string]FetchResponse{
			"/frontend-api/getConfig": {
				StatusCode: 200,
				Kind:       KindOK,
				Body:       []byte(`{"code":1,"data":{"backendVersion":"20261127140856","isEnableRegister":1,"isAuth":1}}`),
			},
			"/frontend-api/getLoginConfig": {
				StatusCode: 200,
				Kind:       KindOK,
				Body:       []byte(`{"code":1,"data":{"theme":"laike","isEnableRegister":1}}`),
			},
			"/frontend-api/getOfficialStatus": {
				StatusCode: 200,
				Kind:       KindOK,
				Body:       []byte(`{"code":1,"data":{"chatgptStatus":"正常运行","claudeStatus":"正常运行","claudeCodeStatus":"正常运行","grokStatus":"正常运行"}}`),
			},
			"/frontend-api/getSubType": {
				StatusCode: 200,
				Kind:       KindOK,
				Body:       []byte(`{"code":1,"data":[{"id":1,"name":"Pro","money":99,"validDays":30,"detail":"[{"name":"chatgpt","isMax":1}]"}]}`),
			},
			"/frontend-api/carpage": {
				StatusCode: 200,
				Kind:       KindOK,
				Body:       []byte(`{"code":1,"data":{"list":[{"carID":"c1","isPro":1,"status":1,"usage":{"deep_research":1}}]}}`),
			},
		},
	}
	res, err := Evaluate(context.Background(), f, "fast.example.com", "https://fast.example.com")
	if err != nil {
		t.Fatalf("Evaluate concurrent returned error: %v", err)
	}
	if res.Verdict != VerdictPublicPurchaseCandidate {
		t.Fatalf("got verdict %s, want PublicPurchaseCandidate", res.Verdict)
	}
	if res.Evidence.Theme != "laike" || !res.Evidence.OfficialStatusHit || res.Evidence.ChatGPTTier != "Pro" || res.Evidence.ChatGPTProCarOnline != 1 {
		t.Fatalf("unexpected concurrent enrichment evidence: %+v", res.Evidence)
	}
}

func TestParseSubTypeDetailPrecedesLegacyIsChatgptPro(t *testing.T) {
	f := &mockFetcher{
		responses: map[string]FetchResponse{
			"/frontend-api/getConfig": {
				StatusCode: 200,
				Kind:       KindOK,
				Body:       []byte(`{"code":1,"data":{"backendVersion":"20260822175216","isAuth":true,"payType":"wxpay,alipay"}}`),
			},
			"/frontend-api/getLoginConfig": {
				StatusCode: 200,
				Kind:       KindOK,
				Body:       []byte(`{"code":1,"data":{"theme":"/pastel/","siteLogo":"/pastel/logo.svg","isEnabledWechat":false}}`),
			},
			"/frontend-api/getOfficialStatus": {
				StatusCode: 200,
				Kind:       KindOK,
				Body:       []byte(`{"code":1,"data":{"chatgptStatus":"正常运行","claudeStatus":"正常运行","claudeCodeStatus":"正常运行","grokStatus":"正常运行"}}`),
			},
			"/frontend-api/getSubType": {
				StatusCode: 200,
				Kind:       KindOK,
				Body:       []byte(`{"code": 1, "data": [{"id": 38, "name": "ChatGPT plus 7天", "money": 15, "validDays": 7, "isShow": 1, "subType": "chatgpt", "isPlus": 1, "isChatgptPro": 1, "detail": "[{\"name\": \"chatgpt\", \"per\": \"24h\", \"limit\": 480, \"isMax\": 0, \"isPlus\": 1}]"}, {"id": 40, "name": "ChatGPT plus 30天", "money": 60, "validDays": 30, "isShow": 1, "subType": "chatgpt", "isPlus": 1, "isChatgptPro": 1, "detail": "[{\"name\": \"chatgpt\", \"per\": \"24h\", \"limit\": 480, \"isMax\": 0, \"isPlus\": 1}]"}, {"id": 187, "name": "ChatGPT Pro 7天套餐", "money": 45, "validDays": 7, "isShow": 1, "subType": "chatgpt", "isPlus": 1, "isChatgptPro": 0, "detail": "[{\"name\": \"chatgpt\", \"per\": \"24h\", \"limit\": 480, \"isPlus\": 1, \"isMax\": 1}]"}, {"id": 188, "name": "ChatGPT Pro 30天套餐", "money": 180, "validDays": 30, "isShow": 1, "subType": "chatgpt", "isPlus": 1, "isChatgptPro": 0, "detail": "[{\"name\": \"chatgpt\", \"per\": \"24h\", \"limit\": 480, \"isPlus\": 1, \"isMax\": 1}]"}]}`),
			},
		},
	}

	res, err := Evaluate(context.Background(), f, "jp.claudexai.com", "https://jp.claudexai.com")
	if err != nil {
		t.Fatalf("Evaluate returned error: %v", err)
	}
	ev := res.Evidence
	if ev.ChatGPTProPlanCount != 2 {
		t.Fatalf("got ChatGPTProPlanCount=%d, want 2", ev.ChatGPTProPlanCount)
	}
	if ev.ChatGPTProMinPrice != 45 || ev.ChatGPTProMinDays != 7 {
		t.Fatalf("got Pro min=%.2f/%dd, want 45/7d", ev.ChatGPTProMinPrice, ev.ChatGPTProMinDays)
	}
	if ev.ChatGPTProDailyPrice != 6 || ev.ChatGPTProDailyPlanDays != 30 {
		t.Fatalf("got Pro daily=%.2f/%dd, want 6.00/30d", ev.ChatGPTProDailyPrice, ev.ChatGPTProDailyPlanDays)
	}
	if ev.ChatGPTPlusMinPrice != 15 || ev.ChatGPTPlusMinDays != 7 {
		t.Fatalf("got Plus min=%.2f/%dd, want 15/7d", ev.ChatGPTPlusMinPrice, ev.ChatGPTPlusMinDays)
	}
	if !ev.PaymentOpen {
		t.Fatalf("expected PaymentOpen=true via payType")
	}
}

func TestEvaluate20261215PastelStaticAndConfig(t *testing.T) {
	f := &mockFetcher{
		responses: map[string]FetchResponse{
			"/frontend-api/getConfig": {StatusCode: 401, Kind: KindOK, Body: []byte("auth required")},
			"/pastel/index.html": {
				StatusCode: 200,
				Kind:       KindOK,
				Body:       []byte(`<!doctype html><head><link rel="icon" href="/pastel/logo.svg" /><script type="module" src="/pastel/assets/sNU6PtH5.js"></script></head>`),
			},
			"/frontend-api/getSubType": {
				StatusCode: 200,
				Kind:       KindOK,
				Body:       []byte(`{"code":-1,"msg":"认证失败，请登陆"}`),
			},
		},
	}

	res, err := Evaluate(context.Background(), f, "pastel202612.example.com", "https://pastel202612.example.com")
	if err != nil {
		t.Fatalf("Evaluate returned error: %v", err)
	}
	if res.Verdict != VerdictNeedsReview {
		t.Fatalf("got verdict %s, want %s", res.Verdict, VerdictNeedsReview)
	}

	// Also verify 20261215 getConfig OAuth & payment fields.
	f2 := &mockFetcher{
		responses: map[string]FetchResponse{
			"/frontend-api/getConfig": {
				StatusCode: 200,
				Kind:       KindOK,
				Body:       []byte(`{"code":1,"data":{"backendVersion":"20261215175424","siteMenuConfig":"{}","vibeCodeNotice":"这是一段足够长的最新公告文本用于生成公告哈希校验","payType":"alipay","isEnableTelegramLogin":true,"isEnableLinuxDoLogin":true,"isAuth":true}}`),
			},
		},
	}
	res2, err := Evaluate(context.Background(), f2, "newcfg.example.com", "https://newcfg.example.com")
	if err != nil {
		t.Fatalf("Evaluate f2 returned error: %v", err)
	}
	if !res2.Evidence.PaymentOpen || res2.Evidence.NoticeHash == "" || len(res2.Evidence.OAuthProviders) != 2 {
		t.Fatalf("unexpected 20261215 config evidence: payment=%v notice=%q oauth=%v",
			res2.Evidence.PaymentOpen, res2.Evidence.NoticeHash, res2.Evidence.OAuthProviders)
	}
}
