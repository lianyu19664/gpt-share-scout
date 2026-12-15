// Package cluster merges, deduplicates, and clusters confirmed gpt-share-server
// probe hits by shared backend attribution fingerprints (car pool, plan set,
// Turnstile site key, faka URL, custom logo, notice hash, and non-CDN origin IP).
package cluster

import (
	"bufio"
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"gpt-share-scout/internal/evaluate"
	"gpt-share-scout/internal/model"
	"gpt-share-scout/internal/store"
)

const maxJSONLLineBytes = 16 << 20

// Record is a normalized probe export record with parsed Evidence.
type Record struct {
	Raw      store.ExportRecord
	Evidence evaluate.Evidence
}

// Group represents one deduplicated backend cluster and its member domains.
type Group struct {
	ID             string
	Representative Record
	Members        []Record
	Reasons        []string
}

// Summary reports aggregate counts from a clustering run.
type Summary struct {
	InputRows        int
	UniqueHosts      int
	ClusteredHosts   int
	UniqueBackends   int
	ProBackends      int
	OnlineProBackend int
	VerdictCounts    map[string]int
}

// ReadRecords reads one or more .jsonl or .jsonl.enc export files and
// deduplicates records by lowercase hostname (keeping the highest-priority record).
func ReadRecords(ctx context.Context, paths []string, decryptKey string) ([]Record, int, error) {
	byHost := make(map[string]Record)
	totalRows := 0

	for _, path := range paths {
		if err := ctx.Err(); err != nil {
			return nil, totalRows, err
		}
		if err := readOneFile(ctx, path, decryptKey, byHost, &totalRows); err != nil {
			return nil, totalRows, err
		}
	}

	out := make([]Record, 0, len(byHost))
	for _, rec := range byHost {
		out = append(out, rec)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Raw.Hostname < out[j].Raw.Hostname
	})
	return out, totalRows, nil
}

func readOneFile(ctx context.Context, path, decryptKey string, byHost map[string]Record, totalRows *int) (retErr error) {
	f, err := os.Open(filepath.Clean(path))
	if err != nil {
		return fmt.Errorf("open probe results %q: %w", path, err)
	}
	defer func() {
		if closeErr := f.Close(); closeErr != nil && retErr == nil {
			retErr = fmt.Errorf("close probe results %q: %w", path, closeErr)
		}
	}()

	var r io.Reader = f
	if strings.HasSuffix(strings.ToLower(path), ".enc") {
		key := strings.TrimSpace(decryptKey)
		if key == "" {
			key = strings.TrimSpace(os.Getenv("ARTIFACT_KEY"))
		}
		dec, decErr := model.NewOpenSSLDecryptReader(f, key)
		if decErr != nil {
			return fmt.Errorf("decrypt probe results %q: %w", path, decErr)
		}
		r = dec
	}

	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 64*1024), maxJSONLLineBytes)
	for scanner.Scan() {
		if err := ctx.Err(); err != nil {
			return err
		}
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var exp store.ExportRecord
		if err := json.Unmarshal([]byte(line), &exp); err != nil {
			continue
		}
		host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(exp.Hostname), "."))
		if host == "" {
			continue
		}
		exp.Hostname = host
		var ev evaluate.Evidence
		if strings.TrimSpace(exp.EvidenceJSON) != "" {
			_ = json.Unmarshal([]byte(exp.EvidenceJSON), &ev)
		}
		*totalRows++
		cand := Record{Raw: exp, Evidence: ev}
		if prev, exists := byHost[host]; !exists || preferRecord(cand, prev) {
			byHost[host] = cand
		}
	}
	if err := scanner.Err(); err != nil {
		return fmt.Errorf("scan probe results %q: %w", path, err)
	}
	return nil
}

func verdictRank(v string) int {
	switch evaluate.Verdict(v) {
	case evaluate.VerdictPublicPurchaseCandidate:
		return 4
	case evaluate.VerdictNeedsReview:
		return 3
	case evaluate.VerdictBlocked:
		return 2
	case evaluate.VerdictWAF:
		return 1
	default:
		return 0
	}
}

func preferRecord(a, b Record) bool {
	if ra, rb := verdictRank(a.Raw.Verdict), verdictRank(b.Raw.Verdict); ra != rb {
		return ra > rb
	}
	if a.Evidence.UsageScore != b.Evidence.UsageScore {
		return a.Evidence.UsageScore > b.Evidence.UsageScore
	}
	if a.Evidence.ChatGPTProCarOnline != b.Evidence.ChatGPTProCarOnline {
		return a.Evidence.ChatGPTProCarOnline > b.Evidence.ChatGPTProCarOnline
	}
	return a.Raw.UpdatedAt > b.Raw.UpdatedAt
}

// WriteMergedJSONL streams deduplicated ExportRecords as newline-delimited JSON.
func WriteMergedJSONL(w io.Writer, records []Record) error {
	bw := bufio.NewWriterSize(w, 64*1024)
	enc := json.NewEncoder(bw)
	for _, rec := range records {
		if err := enc.Encode(rec.Raw); err != nil {
			return fmt.Errorf("encode merged record %s: %w", rec.Raw.Hostname, err)
		}
	}
	return bw.Flush()
}

type dsu struct {
	parent []int
}

func newDSU(n int) *dsu {
	p := make([]int, n)
	for i := range p {
		p[i] = i
	}
	return &dsu{parent: p}
}

func (d *dsu) find(x int) int {
	for d.parent[x] != x {
		d.parent[x] = d.parent[d.parent[x]]
		x = d.parent[x]
	}
	return x
}

func (d *dsu) union(a, b int) {
	ra, rb := d.find(a), d.find(b)
	if ra != rb {
		if ra < rb {
			d.parent[rb] = ra
		} else {
			d.parent[ra] = rb
		}
	}
}

type fpSpec struct {
	label string
	value func(evaluate.Evidence) string
}

var fingerprintSpecs = []fpSpec{
	{label: "车池指纹", value: func(e evaluate.Evidence) string { return normalizeFP(e.CarPoolHash) }},
	{label: "套餐库哈希", value: func(e evaluate.Evidence) string { return normalizeFP(e.PlanSetHash) }},
	{label: "Turnstile密钥", value: func(e evaluate.Evidence) string { return normalizeFP(e.TurnstileSiteKey) }},
	{label: "发卡链接", value: func(e evaluate.Evidence) string { return normalizeFP(e.FakaURL) }},
	{label: "自定义Logo", value: func(e evaluate.Evidence) string { return normalizeFP(e.CustomLogoURL) }},
	{label: "公告哈希", value: func(e evaluate.Evidence) string { return normalizeFP(e.NoticeHash) }},
	{label: "独立源站IP", value: func(e evaluate.Evidence) string { return normalizeFP(e.OriginIP) }},
}

func normalizeFP(v string) string {
	s := strings.TrimSpace(v)
	if s == "" || s == "-" {
		return ""
	}
	return s
}

// BuildClusters groups records matching verdictFilter (empty = PublicPurchaseCandidate)
// by shared backend attribution fingerprints using Union-Find.
func BuildClusters(records []Record, verdictFilter string) []Group {
	filter := strings.TrimSpace(verdictFilter)
	if filter == "" {
		filter = string(evaluate.VerdictPublicPurchaseCandidate)
	}
	filtered := make([]Record, 0, len(records))
	for _, r := range records {
		if filter == "*" || strings.EqualFold(r.Raw.Verdict, filter) {
			filtered = append(filtered, r)
		}
	}
	if len(filtered) == 0 {
		return nil
	}

	uf := newDSU(len(filtered))
	for _, spec := range fingerprintSpecs {
		firstIdx := make(map[string]int)
		for i, rec := range filtered {
			val := spec.value(rec.Evidence)
			if val == "" {
				continue
			}
			if prev, ok := firstIdx[val]; ok {
				uf.union(prev, i)
			} else {
				firstIdx[val] = i
			}
		}
	}

	buckets := make(map[int][]Record)
	for i, rec := range filtered {
		root := uf.find(i)
		buckets[root] = append(buckets[root], rec)
	}

	groups := make([]Group, 0, len(buckets))
	for _, members := range buckets {
		sort.Slice(members, func(i, j int) bool {
			return memberBetter(members[i], members[j])
		})
		reasons := sharedReasons(members)
		groups = append(groups, Group{
			Representative: members[0],
			Members:        members,
			Reasons:        reasons,
		})
	}

	sort.Slice(groups, func(i, j int) bool {
		a, b := groups[i].Representative, groups[j].Representative
		if a.Evidence.ChatGPTProCarOnline != b.Evidence.ChatGPTProCarOnline {
			return a.Evidence.ChatGPTProCarOnline > b.Evidence.ChatGPTProCarOnline
		}
		if a.Evidence.ChatGPTProCarWithUsage != b.Evidence.ChatGPTProCarWithUsage {
			return a.Evidence.ChatGPTProCarWithUsage > b.Evidence.ChatGPTProCarWithUsage
		}
		if a.Evidence.UsageScore != b.Evidence.UsageScore {
			return a.Evidence.UsageScore > b.Evidence.UsageScore
		}
		if len(groups[i].Members) != len(groups[j].Members) {
			return len(groups[i].Members) > len(groups[j].Members)
		}
		return a.Raw.Hostname < b.Raw.Hostname
	})

	for idx := range groups {
		groups[idx].ID = fmt.Sprintf("C%02d", idx+1)
	}
	return groups
}

func memberBetter(a, b Record) bool {
	if a.Evidence.IsProxy != b.Evidence.IsProxy {
		return !a.Evidence.IsProxy
	}
	if a.Evidence.ChatGPTProCarOnline != b.Evidence.ChatGPTProCarOnline {
		return a.Evidence.ChatGPTProCarOnline > b.Evidence.ChatGPTProCarOnline
	}
	if a.Evidence.ChatGPTProDailyPrice > 0 && b.Evidence.ChatGPTProDailyPrice == 0 {
		return true
	}
	if b.Evidence.ChatGPTProDailyPrice > 0 && a.Evidence.ChatGPTProDailyPrice == 0 {
		return false
	}
	if a.Evidence.UsageScore != b.Evidence.UsageScore {
		return a.Evidence.UsageScore > b.Evidence.UsageScore
	}
	if len(a.Raw.Hostname) != len(b.Raw.Hostname) {
		return len(a.Raw.Hostname) < len(b.Raw.Hostname)
	}
	return a.Raw.Hostname < b.Raw.Hostname
}

func sharedReasons(members []Record) []string {
	if len(members) <= 1 {
		return nil
	}
	var reasons []string
	for _, spec := range fingerprintSpecs {
		counts := make(map[string]int)
		shared := false
		for _, m := range members {
			val := spec.value(m.Evidence)
			if val == "" {
				continue
			}
			counts[val]++
			if counts[val] >= 2 {
				shared = true
				break
			}
		}
		if shared {
			reasons = append(reasons, spec.label)
		}
	}
	sort.Strings(reasons)
	return reasons
}

// WriteClusteredCSV writes all clustered hosts in UTF-8 BOM CSV format.
func WriteClusteredCSV(w io.Writer, groups []Group) error {
	if _, err := w.Write([]byte{0xEF, 0xBB, 0xBF}); err != nil {
		return err
	}
	cw := csv.NewWriter(w)
	header := []string{
		"同后端集群", "同源站点数", "集群角色", "同源归因依据", "域名", "访问链接", "站点名称",
		"分销代理(isProxy)", "ChatGPT实证等级", "Pro核验依据", "使用程度评级", "使用程度得分",
		"购买方式", "发卡链接", "在线Pro车(带真实余量/总Pro车)", "Pro折合最低天价(≤45天)", "Pro最低单笔/天数", "仅Plus最低价/天数",
		"配额窗口示例", "车队总数(在线/无冷却/活跃繁忙)", "高阶余量车(深度研究/生图/Codex)",
		"ChatGPT增值能力", "独立源站IP", "车池指纹", "套餐库哈希", "公告哈希", "已开通AI产品", "后端版本",
	}
	if err := cw.Write(header); err != nil {
		return err
	}
	for _, g := range groups {
		reasonStr := dash(strings.Join(g.Reasons, " + "))
		for idx, m := range g.Members {
			role := "主站代表"
			if idx > 0 {
				role = "同源镜像/分销"
			}
			ev := m.Evidence
			row := []string{
				g.ID,
				strconv.Itoa(len(g.Members)),
				role,
				reasonStr,
				m.Raw.Hostname,
				m.Raw.Origin,
				dash(ev.SiteName),
				boolCN(ev.IsProxy),
				tierCN(ev.ChatGPTTier),
				proEvidenceCN(ev.ProEvidence),
				usageLevelCN(ev.UsageLevel),
				strconv.Itoa(ev.UsageScore),
				formatPurchaseChannel(ev),
				dash(ev.FakaURL),
				formatProCars(ev),
				formatDailyPrice(ev),
				formatPriceDays(ev.ChatGPTProMinPrice, ev.ChatGPTProMinDays),
				formatPriceDays(ev.ChatGPTPlusMinPrice, ev.ChatGPTPlusMinDays),
				dash(ev.ChatGPTQuotaSummary),
				formatFleet(ev),
				formatHighUsage(ev),
				dash(formatCapabilities(ev)),
				dash(ev.OriginIP),
				dash(ev.CarPoolHash),
				dash(ev.PlanSetHash),
				dash(ev.NoticeHash),
				dash(strings.Join(ev.AuthorizedProducts, "、")),
				dash(m.Raw.BackendVersion),
			}
			if err := cw.Write(row); err != nil {
				return err
			}
		}
	}
	cw.Flush()
	return cw.Error()
}

// WriteUniqueProCSV writes one representative row per cluster that has online Pro cars > 0.
func WriteUniqueProCSV(w io.Writer, groups []Group) error {
	if _, err := w.Write([]byte{0xEF, 0xBB, 0xBF}); err != nil {
		return err
	}
	cw := csv.NewWriter(w)
	header := []string{
		"同后端集群", "域名", "访问链接", "站点名称", "购买方式", "发卡链接", "在线Pro车(带真实余量/总Pro车)",
		"Pro折合最低天价(≤45天)", "Pro最低单笔/天数", "仅Plus最低价/天数", "配额窗口示例",
		"车队总数(在线/无冷却/活跃繁忙)", "高阶余量车(深度研究/生图/Codex)", "ChatGPT增值能力",
		"使用程度评级", "使用程度得分", "Pro核验依据", "同源站点数", "同源备用域名", "已开通AI产品", "后端版本",
	}
	if err := cw.Write(header); err != nil {
		return err
	}
	for _, g := range groups {
		rep := g.Representative
		ev := rep.Evidence
		if ev.ChatGPTProCarOnline <= 0 {
			continue
		}
		var backups []string
		for _, m := range g.Members[1:] {
			backups = append(backups, m.Raw.Hostname)
		}
		row := []string{
			g.ID,
			rep.Raw.Hostname,
			rep.Raw.Origin,
			dash(ev.SiteName),
			formatPurchaseChannel(ev),
			dash(ev.FakaURL),
			formatProCars(ev),
			formatDailyPrice(ev),
			formatPriceDays(ev.ChatGPTProMinPrice, ev.ChatGPTProMinDays),
			formatPriceDays(ev.ChatGPTPlusMinPrice, ev.ChatGPTPlusMinDays),
			dash(ev.ChatGPTQuotaSummary),
			formatFleet(ev),
			formatHighUsage(ev),
			dash(formatCapabilities(ev)),
			usageLevelCN(ev.UsageLevel),
			strconv.Itoa(ev.UsageScore),
			proEvidenceCN(ev.ProEvidence),
			strconv.Itoa(len(g.Members)),
			dash(strings.Join(backups, "、")),
			dash(strings.Join(ev.AuthorizedProducts, "、")),
			dash(rep.Raw.BackendVersion),
		}
		if err := cw.Write(row); err != nil {
			return err
		}
	}
	cw.Flush()
	return cw.Error()
}

// ComputeSummary calculates aggregate telemetry for a clustering run.
func ComputeSummary(inputRows int, records []Record, groups []Group) Summary {
	s := Summary{
		InputRows:      inputRows,
		UniqueHosts:    len(records),
		UniqueBackends: len(groups),
		VerdictCounts:  make(map[string]int),
	}
	for _, r := range records {
		s.VerdictCounts[r.Raw.Verdict]++
	}
	for _, g := range groups {
		s.ClusteredHosts += len(g.Members)
		ev := g.Representative.Evidence
		if ev.ChatGPTTier == "Pro" {
			s.ProBackends++
		}
		if ev.ChatGPTProCarOnline > 0 {
			s.OnlineProBackend++
		}
	}
	return s
}

func dash(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return "-"
	}
	return s
}

func formatPurchaseChannel(ev evaluate.Evidence) string {
	switch {
	case ev.PaymentOpen && ev.HasFaka:
		return "站内支付+外链发卡"
	case ev.PaymentOpen:
		return "站内支付"
	case ev.HasFaka:
		return "外链发卡"
	default:
		return "仅兑换码/未开放"
	}
}

func boolCN(v bool) string {
	if v {
		return "是"
	}
	return "否"
}

func tierCN(t string) string {
	switch t {
	case "Pro":
		return "实证含Pro"
	case "ProOffline":
		return "Pro离线/无余量"
	case "Plus":
		return "Plus"
	case "Standard":
		return "基础ChatGPT"
	default:
		return dash(t)
	}
}

func proEvidenceCN(p string) string {
	switch p {
	case "car+plan":
		return "在线Pro车+Pro套餐双证"
	case "car_online":
		return "实测在线Pro车"
	case "plan":
		return "公开Pro套餐"
	case "switch_only":
		return "仅开关(非实证)"
	default:
		return dash(p)
	}
}

func usageLevelCN(l string) string {
	switch l {
	case "High":
		return "高"
	case "Medium":
		return "中"
	case "Low":
		return "低"
	default:
		return dash(l)
	}
}

func formatProCars(ev evaluate.Evidence) string {
	if ev.ChatGPTProCarOnline == 0 && ev.ChatGPTProCarCount == 0 {
		return "0"
	}
	return fmt.Sprintf("%d (%d/%d)", ev.ChatGPTProCarOnline, ev.ChatGPTProCarWithUsage, ev.ChatGPTProCarCount)
}

func formatDailyPrice(ev evaluate.Evidence) string {
	if ev.ChatGPTProDailyPrice <= 0 {
		return "-"
	}
	if ev.ChatGPTProDailyPlanDays > 0 {
		return fmt.Sprintf("¥%.2f/天 (%d天卡)", ev.ChatGPTProDailyPrice, ev.ChatGPTProDailyPlanDays)
	}
	return fmt.Sprintf("¥%.2f/天", ev.ChatGPTProDailyPrice)
}

func formatPriceDays(price float64, days int) string {
	if price <= 0 {
		return "-"
	}
	if days > 0 {
		return fmt.Sprintf("¥%.2f/%d天", price, days)
	}
	return fmt.Sprintf("¥%.2f", price)
}

func formatFleet(ev evaluate.Evidence) string {
	if ev.ChatGPTCarTotal == 0 {
		return "-"
	}
	return fmt.Sprintf("%d (%d/%d/%d)", ev.ChatGPTCarTotal, ev.ChatGPTCarOnline, ev.ChatGPTCarReady, ev.ChatGPTCarBusy)
}

func formatHighUsage(ev evaluate.Evidence) string {
	return fmt.Sprintf("%d/%d/%d", ev.ChatGPTDeepResearchCars, ev.ChatGPTImageGenCars, ev.ChatGPTCodexUsageCars)
}

func formatCapabilities(ev evaluate.Evidence) string {
	var caps []string
	if ev.CrossChatEnabled {
		caps = append(caps, "跨车同步")
	}
	if ev.FileBackupEnabled {
		caps = append(caps, "文件云备份")
	}
	if ev.ChatGPTWorkEnabled || ev.CodexEnabled {
		caps = append(caps, "Work/Codex")
	}
	if ev.ChatGPTAPIIncluded {
		caps = append(caps, "含API")
	}
	if ev.ShowUsageEnabled {
		caps = append(caps, "透明余量")
	}
	if ev.HasFreeChatGPT {
		caps = append(caps, "免费公共车")
	}
	if ev.VoiceEnabled {
		caps = append(caps, "实时语音")
	}
	return strings.Join(caps, "、")
}

// ResolveInputFiles resolves a file, directory, or glob pattern of .jsonl/.jsonl.enc files.
func ResolveInputFiles(raw string) ([]string, error) {
	cleaned := strings.TrimSpace(raw)
	if cleaned == "" {
		return nil, errors.New("cluster input path is empty")
	}
	if strings.ContainsAny(cleaned, "*?[") {
		matches, err := filepath.Glob(cleaned)
		if err != nil {
			return nil, fmt.Errorf("glob %q: %w", cleaned, err)
		}
		if len(matches) == 0 {
			return nil, fmt.Errorf("no probe result files matched %q", cleaned)
		}
		sort.Strings(matches)
		return matches, nil
	}
	info, err := os.Stat(cleaned)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return []string{filepath.Clean(cleaned)}, nil
	}
	entries, err := os.ReadDir(cleaned)
	if err != nil {
		return nil, err
	}
	var files []string
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		lower := strings.ToLower(entry.Name())
		if strings.HasSuffix(lower, ".jsonl") || strings.HasSuffix(lower, ".jsonl.enc") {
			files = append(files, filepath.Join(cleaned, entry.Name()))
		}
	}
	if len(files) == 0 {
		return nil, fmt.Errorf("directory %q contains no .jsonl or .jsonl.enc files", cleaned)
	}
	sort.Strings(files)
	return files, nil
}
