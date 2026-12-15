package probe

import (
	"strings"
)

// DefaultAIKeywordSubstrings contains high-signal AI, LLM, and GPT-share
// ecosystem terms matched as substrings inside normalized hostnames.
var DefaultAIKeywordSubstrings = []string{
	// GPT / OpenAI / share-panel / relay ecosystem
	"gpt", "chatgpt", "openai", "oaifree", "pandora", "fuclaude", "laike",
	"xyhelper", "shareai", "aishare", "nextchat", "oneapi", "newapi",
	"lobechat", "fastgpt", "openwebui", "litellm", "dify", "coze",
	"codex", "sharegpt", "openchat",
	"librechat", "chatnio", "chathub", "chatbox", "onehub", "voapi",
	"veloera", "rixapi", "subapi",
	// Major LLM & AI models / platforms / aliases
	"claude", "anthropic", "gemini", "deepseek", "grok", "mistral", "llama",
	"perplexity", "copilot", "midjourney", "sora", "runway", "suno", "udio",
	"cursor", "windsurf", "ollama", "vllm", "openrouter", "siliconflow",
	"kimi", "moonshot", "qwen", "tongyi", "wenxin", "yiyan", "zhipu",
	"chatglm", "baichuan", "minimax", "doubao", "ernie", "deepmind",
	"manus", "notebooklm", "hunyuan", "kling", "jimeng", "hailuo", "trae", "qoder",
	"sonnet", "opus", "haiku", "gemi", "groq", "cohere", "cerebras",
	"togetherai", "civitai", "ideogram", "recraft", "elevenlabs",
	"stepfun", "lingyi", "tiangong", "yuanbao", "lovable", "tabnine",
	// Compound AI / sharing / proxy terms
	"aichat", "chatai", "aigc", "aibot", "aihub", "aipro", "aiplus",
	"aicloud", "aiapi", "llm", "chatbot", "agent", "neural",
	"askai", "useai", "myai", "vipai", "proai", "plusai", "superai",
	"smartai", "magicai", "fastai", "easyai", "allai", "oneai",
	"aibox", "ailab", "aistudio", "aitools", "aitool", "aiteam", "aiwork",
	"aifree", "aivip", "aimax", "aiultra", "aicar", "aiyun", "aimirror",
	"aicode", "aidev", "aiweb", "aiapp", "aiflow", "aispace", "aiverse",
	"aiworld", "aizone", "ailink", "ainode", "aigate", "aiproxy",
	"aistore", "aishop", "aifaka", "aihezu", "aipinche",
	"goai", "getai", "tryai", "buyai", "topai", "bestai", "coolai",
	"hotai", "newai", "nowai", "nextai", "metaai", "loveai", "starai",
	"skyai", "cloudai", "freeai", "teamai", "workai", "codeai", "devai",
	"hubai", "labai", "boxai", "flowai", "linkai", "nodeai", "proxyai",
	"mirrorai", "pinai", "yunai",
	// Chinese pinyin sharing / mirror / card / academic terms
	"gongxiang", "pinche", "hezu", "jingxiang", "faka", "chedui",
	"shangche", "kaiche", "zhongzhuan", "suanli", "zhushou", "zhineng", "duihua",
	"kami", "gouka", "tika", "daichong", "hegou", "chepiao", "chewei",
	"zhuanche", "gongche", "pinhao", "gongyi", "zhilian", "juhe",
	"xueshu", "keyan", "lunwen", "shengtu", "mianfei",
	"zhixiang", "zhiyun", "zhinao", "xinglian", "xinghuo",
}

// DefaultAIExactTokens contains short/generic tokens matched only on exact
// label/hyphen token boundaries (e.g. "ai.example.com", "my-ai.com", "foo.ai",
// "yun.example.cn", "pro.example.com") so common unrelated words like "mail",
// "china", "daily", "product", or "network" are never false-matched.
// Non-".ai" TLD labels are excluded from exact token matching to avoid sweeping
// entire TLDs like ".pro", ".work", or ".cc".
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
	"o4":       {},
	"r1":       {},
	"v3":       {},
	"mj":       {},
	"glm":      {},
	"pool":     {},
	"fleet":    {},
	"relay":    {},
	"pin":      {},
	"zu":       {},
	"lab":      {},
	"panel":    {},
	"proxy":    {},
	"hub":      {},
	"studio":   {},
	"cc":       {},
	"ds":       {},
}

type acNode struct {
	next  [256]int32
	fail  int32
	match bool
}

// acMatcher is a compiled Aho-Corasick DFA that checks whether a string
// contains any pattern in a single O(len(s)) pass with zero allocations.
type acMatcher struct {
	nodes []acNode
}

func newACMatcher(patterns []string) *acMatcher {
	if len(patterns) == 0 {
		return nil
	}
	nodes := make([]acNode, 1, len(patterns)*4)
	inserted := false
	for _, p := range patterns {
		if p == "" {
			continue
		}
		inserted = true
		cur := int32(0)
		for i := 0; i < len(p); i++ {
			b := p[i]
			nxt := nodes[cur].next[b]
			if nxt == 0 {
				nxt = int32(len(nodes))
				nodes = append(nodes, acNode{})
				nodes[cur].next[b] = nxt
			}
			cur = nxt
		}
		nodes[cur].match = true
	}
	if !inserted {
		return nil
	}

	queue := make([]int32, 0, len(nodes))
	for b := 0; b < 256; b++ {
		if nxt := nodes[0].next[b]; nxt != 0 {
			nodes[nxt].fail = 0
			queue = append(queue, nxt)
		}
	}
	for head := 0; head < len(queue); head++ {
		u := queue[head]
		f := nodes[u].fail
		if nodes[f].match {
			nodes[u].match = true
		}
		for b := 0; b < 256; b++ {
			v := nodes[u].next[b]
			if v != 0 {
				nodes[v].fail = nodes[f].next[b]
				queue = append(queue, v)
			} else {
				nodes[u].next[b] = nodes[f].next[b]
			}
		}
	}
	return &acMatcher{nodes: nodes}
}

func (a *acMatcher) containsAny(s string) bool {
	if a == nil || len(a.nodes) == 0 {
		return false
	}
	state := int32(0)
	for i := 0; i < len(s); i++ {
		state = a.nodes[state].next[s[i]]
		if a.nodes[state].match {
			return true
		}
	}
	return false
}

// KeywordMatcher filters hostnames using either the built-in AI whitelist
// ("ai") or a custom comma-separated keyword list. A nil matcher accepts all
// hostnames (full-scan mode).
type KeywordMatcher struct {
	ac          *acMatcher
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
			ac:          newACMatcher(DefaultAIKeywordSubstrings),
			exactTokens: DefaultAIExactTokens,
		}
	}
	var substrings []string
	exactTokens := make(map[string]struct{})
	for _, raw := range strings.Split(trimmed, ",") {
		tok := strings.TrimSpace(raw)
		if tok == "" {
			continue
		}
		if tok == "ai" {
			substrings = append(substrings, DefaultAIKeywordSubstrings...)
			for k := range DefaultAIExactTokens {
				exactTokens[k] = struct{}{}
			}
			continue
		}
		if len(tok) <= 2 {
			exactTokens[tok] = struct{}{}
		} else {
			substrings = append(substrings, tok)
		}
	}
	ac := newACMatcher(substrings)
	if ac == nil && len(exactTokens) == 0 {
		return nil
	}
	return &KeywordMatcher{
		ac:          ac,
		exactTokens: exactTokens,
	}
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
	if m.ac != nil && m.ac.containsAny(h) {
		return true
	}
	if len(m.exactTokens) > 0 {
		lastDot := strings.LastIndexByte(h, '.')
		scanEnd := len(h)
		if lastDot >= 0 && h[lastDot+1:] != "ai" {
			scanEnd = lastDot
		}
		start := 0
		for i := 0; i <= scanEnd; i++ {
			if i == scanEnd || h[i] == '.' {
				label := h[start:i]
				if len(label) > 0 {
					if _, ok := m.exactTokens[label]; ok {
						return true
					}
					if strings.IndexByte(label, '-') >= 0 {
						pStart := 0
						for j := 0; j <= len(label); j++ {
							if j == len(label) || label[j] == '-' {
								if j > pStart {
									if _, ok := m.exactTokens[label[pStart:j]]; ok {
										return true
									}
								}
								pStart = j + 1
							}
						}
					}
				}
				start = i + 1
			}
		}
	}
	return false
}
