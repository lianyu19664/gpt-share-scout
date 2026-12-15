package probe

import (
	"strings"
)

// DefaultAIKeywordSubstrings contains high-signal AI, LLM, and GPT-share
// ecosystem terms matched as substrings inside normalized hostnames.
var DefaultAIKeywordSubstrings = []string{
	// GPT / OpenAI / share-panel ecosystem
	"gpt", "chatgpt", "openai", "oaifree", "pandora", "fuclaude", "laike",
	"xyhelper", "shareai", "aishare", "nextchat", "oneapi", "newapi",
	"lobechat", "fastgpt", "openwebui", "litellm", "dify", "coze",
	"codex", "sharegpt", "openchat",
	// Major LLM & AI models / platforms
	"claude", "anthropic", "gemini", "deepseek", "grok", "mistral", "llama",
	"perplexity", "copilot", "midjourney", "sora", "runway", "suno", "udio",
	"cursor", "windsurf", "ollama", "vllm", "openrouter", "siliconflow",
	"kimi", "moonshot", "qwen", "tongyi", "wenxin", "yiyan", "zhipu",
	"chatglm", "baichuan", "minimax", "doubao", "ernie", "deepmind",
	"manus", "notebooklm", "hunyuan", "kling", "jimeng", "hailuo", "trae", "qoder",
	// Compound AI / sharing / proxy terms
	"aichat", "chatai", "aigc", "aibot", "aihub", "aipro", "aiplus",
	"aicloud", "aiapi", "llm", "chatbot", "agent", "neural",
	"askai", "useai", "myai", "vipai", "proai", "plusai", "superai",
	"smartai", "magicai", "fastai", "easyai", "allai", "oneai",
	// Chinese pinyin sharing / mirror / relay terms
	"gongxiang", "pinche", "hezu", "jingxiang", "faka", "chedui",
	"shangche", "kaiche", "zhongzhuan", "suanli", "zhushou", "zhineng", "duihua",
}

// DefaultAIExactTokens contains short/generic tokens matched only on exact
// label/hyphen token boundaries (e.g. "ai.example.com", "my-ai.com", "foo.ai",
// "yun.example.cn", "pro.example.com") so common unrelated words like "mail",
// "china", "daily", "product", or "network" are never false-matched.
// Non-".ai" TLD labels are excluded from exact token matching to avoid sweeping
// entire TLDs like ".pro" or ".work".
var DefaultAIExactTokens = map[string]struct{}{
	"ai":       {},
	"oai":      {},
	"xai":      {},
	"chat":     {},
	"bot":      {},
	"poe":      {},
	"yun":      {},
	"plus":     {},
	"pro":      {},
	"business": {},
	"free":     {},
	"work":     {},
	"share":    {},
	"team":     {},
	"mirror":   {},
	"car":      {},
	"cars":     {},
	"max":      {},
	"ultra":    {},
	"vip":      {},
	"ka":       {},
	"che":      {},
	"ask":      {},
	"o1":       {},
	"o3":       {},
}

// KeywordMatcher filters hostnames using either the built-in AI whitelist
// ("ai") or a custom comma-separated keyword list. A nil matcher accepts all
// hostnames (full-scan mode).
type KeywordMatcher struct {
	substrings  []string
	exactTokens map[string]struct{}
}

// NewKeywordMatcher compiles a keyword filter specification.
//   - "" or "none" or "all": returns nil (disables filtering; full scan)
//   - "ai": enables the built-in curated AI/LLM/GPT-share whitelist
//   - comma-separated terms: matches custom substrings (tokens <= 2 chars use exact boundary matching)
func NewKeywordMatcher(spec string) *KeywordMatcher {
	trimmed := strings.TrimSpace(strings.ToLower(spec))
	if trimmed == "" || trimmed == "none" || trimmed == "all" {
		return nil
	}
	if trimmed == "ai" {
		return &KeywordMatcher{
			substrings:  DefaultAIKeywordSubstrings,
			exactTokens: DefaultAIExactTokens,
		}
	}
	m := &KeywordMatcher{
		exactTokens: make(map[string]struct{}),
	}
	for _, raw := range strings.Split(trimmed, ",") {
		tok := strings.TrimSpace(raw)
		if tok == "" {
			continue
		}
		if tok == "ai" {
			m.substrings = append(m.substrings, DefaultAIKeywordSubstrings...)
			for k := range DefaultAIExactTokens {
				m.exactTokens[k] = struct{}{}
			}
			continue
		}
		if len(tok) <= 2 {
			m.exactTokens[tok] = struct{}{}
		} else {
			m.substrings = append(m.substrings, tok)
		}
	}
	if len(m.substrings) == 0 && len(m.exactTokens) == 0 {
		return nil
	}
	return m
}

// Match reports whether hostname matches the keyword whitelist.
func (m *KeywordMatcher) Match(hostname string) bool {
	if m == nil {
		return true
	}
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(hostname), "."))
	if h == "" {
		return false
	}
	for _, sub := range m.substrings {
		if strings.Contains(h, sub) {
			return true
		}
	}
	if len(m.exactTokens) > 0 {
		labels := strings.Split(h, ".")
		limit := len(labels)
		if limit > 1 && labels[limit-1] != "ai" {
			limit--
		}
		for _, label := range labels[:limit] {
			if _, ok := m.exactTokens[label]; ok {
				return true
			}
			if strings.ContainsRune(label, '-') {
				for _, part := range strings.Split(label, "-") {
					if _, ok := m.exactTokens[part]; ok {
						return true
					}
				}
			}
		}
	}
	return false
}
