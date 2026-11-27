package evaluate

import (
	"context"
	"errors"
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
