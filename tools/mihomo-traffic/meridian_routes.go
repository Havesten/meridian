package route

import (
	"github.com/metacubex/chi/render"
	"github.com/metacubex/http"
	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"
	"github.com/metacubex/mihomo/tunnel"
	"github.com/metacubex/mihomo/tunnel/statistic"
	"strconv"
	"strings"
)

func getConnectionSummary(w http.ResponseWriter, r *http.Request) {
	limit := 30
	if raw := r.URL.Query().Get("limit"); raw != "" {
		value, err := strconv.Atoi(raw)
		if err != nil || value < 0 || value > 30 {
			render.Status(r, 400)
			render.JSON(w, r, ErrBadRequest)
			return
		}
		limit = value
	}
	render.JSON(w, r, statistic.DefaultManager.ConnectionSummary(limit))
}

// This is a side-effect-free domain-only configuration evaluation. It does
// not resolve DNS, open connections, or increment the core's hit counters.
func inspectDomainRules(w http.ResponseWriter, r *http.Request) {
	domain := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(r.URL.Query().Get("domain")), "."))
	if domain == "" || len(domain) > 253 || strings.ContainsAny(domain, "/:@ \t\r\n") {
		render.Status(r, 400)
		render.JSON(w, r, ErrBadRequest)
		return
	}
	for _, label := range strings.Split(domain, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			render.Status(r, 400)
			render.JSON(w, r, ErrBadRequest)
			return
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				render.Status(r, 400)
				render.JSON(w, r, ErrBadRequest)
				return
			}
		}
	}
	render.JSON(w, r, inspectDomainRuleConfiguration(domain, tunnel.Rules(), tunnel.RuleProviders()))
}

func inspectDomainRuleConfiguration(domain string, rules []C.Rule, providers map[string]P.RuleProvider) map[string]any {
	matches := make([]map[string]any, 0, 8)
	skipped := 0
	truncated := false
	for index, rule := range rules {
		if wrapped, ok := rule.(C.RuleWrapper); ok {
			if wrapped.IsDisabled() {
				continue
			}
			rule = wrapped.Unwrap()
		}
		supported := false
		switch rule.RuleType() {
		case C.Domain, C.DomainSuffix, C.DomainKeyword, C.DomainRegex, C.DomainWildcard, C.GEOSITE, C.MATCH:
			supported = true
		case C.RuleSet:
			if p, ok := providers[rule.Payload()]; ok && p.Behavior() == P.Domain {
				supported = true
			}
		}
		if !supported {
			skipped++
			continue
		}
		matched, policy := rule.Match(&C.Metadata{Host: domain}, C.RuleMatchHelper{})
		if matched {
			matches = append(matches, map[string]any{"index": index, "rule": rule.RuleType().String() + "," + rule.Payload(), "policy": policy, "source": rule.Payload(), "unresolved_before": skipped})
			if len(matches) == 32 {
				truncated = index+1 < len(rules)
				break
			}
		}
	}
	note := "域名配置推演。未执行 DNS 查询；IP、端口、进程及复合规则未参与，不代表真实连接的最终命中。"
	if truncated {
		note += "结果达到 32 项上限，后续规则未继续推演。"
	}
	return map[string]any{"ok": true, "domain": domain, "mode": "configuration", "matches": matches, "skipped_count": skipped, "truncated": truncated, "complete": skipped == 0 && !truncated, "note": note}
}
