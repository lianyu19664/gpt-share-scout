package probe

import "testing"

func TestKeywordMatcherAIWhitelist(t *testing.T) {
	t.Parallel()
	if m := NewKeywordMatcher(""); m != nil {
		t.Fatal("empty spec should return nil matcher (full scan)")
	}
	m := NewKeywordMatcher("ai")
	if m == nil {
		t.Fatal("expected non-nil AI matcher")
	}

	shouldMatch := []string{
		"gpt.example.com",
		"share.chatgpt-plus.xyz",
		"ai.example.org",
		"my-ai.site",
		"coolapp.ai",
		"COOLAPP.AI.",
		"ai",
		"chat.mydomain.net",
		"claude.proxy.top",
		"deepseek-api.shop",
		"oaifree.club",
		"laike.demo.com",
		"fuclaude.example.com",
		"xai.example.com",
		"yun.example.cn",
		"my-yun.com",
		"plus.example.com",
		"pro.example.com",
		"my-pro.cn",
		"business.example.com",
		"free.example.com",
		"work.example.com",
		"share.example.com",
		"team.example.com",
		"mirror.example.org",
		"car.example.cn",
		"cars.example.com",
		"vip.example.com",
		"ka.example.cn",
		"che.example.cn",
		"o3.example.com",
		"jingxiang.example.com",
		"faka-shop.cn",
		"codex.example.dev",
		"manus.example.com",
		"sharegpt.example.com",
		"aichat-hub.example.org",
		"sonnet.example.com",
		"gemi.example.com",
		"kami-shop.cn",
		"gongyi.example.org",
		"xueshu-mirror.cn",
		"aibox.example.com",
		"pinai.example.com",
		"mj.example.com",
		"pool.example.com",
		"relay.example.net",
		"lab.example.org",
		"cc.example.com",
	}
	for _, host := range shouldMatch {
		if !m.Match(host) {
			t.Errorf("expected AI whitelist to match %q", host)
		}
	}

	shouldSkip := []string{
		"",
		"   ",
		"mail.example.com",
		"china.example.org",
		"daily-news.com",
		"paint-shop.net",
		"train.station.org",
		"www.google.com",
		"blog.mywebsite.org",
		"product.example.org",
		"project-demo.com",
		"network.example.com",
		"freedom.example.org",
		"plush-toy.com",
		"plumber.pro",
		"freelancer.work",
		"random-site.cc",
		"cartoon.example.com",
		"steam.example.com",
	}
	for _, host := range shouldSkip {
		if m.Match(host) {
			t.Errorf("expected AI whitelist to reject non-AI host %q", host)
		}
	}
}

func TestKeywordMatcherCustomSpec(t *testing.T) {
	t.Parallel()
	m := NewKeywordMatcher("gpt, customword, ml")
	if !m.Match("mygpt.com") || !m.Match("customword.org") || !m.Match("ml.example.com") {
		t.Fatal("expected custom keywords to match")
	}
	if m.Match("html.example.com") {
		t.Fatal("2-char token 'ml' must not substring-match 'html'")
	}
}

func TestACMatcherOverlappingPatterns(t *testing.T) {
	t.Parallel()
	m := NewKeywordMatcher("abc, bcde, cdef, def")
	for _, host := range []string{"xxabcyy.com", "zzdef.net", "12bcde34.org", "cdef.io"} {
		if !m.Match(host) {
			t.Errorf("expected AC matcher to match %q", host)
		}
	}
	for _, host := range []string{"acdf.com", "bdce.org", "xyz.net"} {
		if m.Match(host) {
			t.Errorf("expected AC matcher to skip %q", host)
		}
	}
}
