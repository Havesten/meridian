package route

import (
	"strings"
	"testing"

	C "github.com/metacubex/mihomo/constant"
	R "github.com/metacubex/mihomo/rules/common"
)

// Non-domain rules must be skipped before their matchers can resolve an IP or
// consult process metadata. The embedded interface supplies unused methods.
type meridianUnsupportedRule struct{ C.Rule }

func (meridianUnsupportedRule) RuleType() C.RuleType { return C.IPCIDR }
func (meridianUnsupportedRule) Match(*C.Metadata, C.RuleMatchHelper) (bool, string) {
	panic("domain inspection invoked an unsupported matcher")
}

func TestMeridianDomainRuleMatchLimitIsExplicit(t *testing.T) {
	rules := make([]C.Rule, 32)
	for i := range rules {
		rules[i] = R.NewMatch("DIRECT")
	}
	exact := inspectDomainRuleConfiguration("example.com", rules, nil)
	if len(exact["matches"].([]map[string]any)) != 32 || exact["truncated"] != false || exact["complete"] != true {
		t.Fatalf("exactly 32 matches at the end must remain complete: %+v", exact)
	}
	rules = append(rules, meridianUnsupportedRule{})
	limited := inspectDomainRuleConfiguration("example.com", rules, nil)
	if len(limited["matches"].([]map[string]any)) != 32 || limited["truncated"] != true || limited["complete"] != false || limited["skipped_count"] != 0 {
		t.Fatalf("unvisited rules must not be reported as complete: %+v", limited)
	}
	if !strings.Contains(limited["note"].(string), "32 项上限") {
		t.Fatal("truncation note is missing")
	}
}

func TestMeridianDomainRuleInspectionSkipsNonDomainMatchers(t *testing.T) {
	rules := []C.Rule{meridianUnsupportedRule{}, R.NewDomainSuffix("example.com", "DIRECT"), R.NewMatch("PROXY")}
	result := inspectDomainRuleConfiguration("sub.example.com", rules, nil)
	matches := result["matches"].([]map[string]any)
	if len(matches) != 2 || matches[0]["policy"] != "DIRECT" || matches[0]["unresolved_before"] != 1 || result["complete"] != false || result["truncated"] != false {
		t.Fatalf("unsupported rules must remain explicit without invoking them: %+v", result)
	}
	boundary := inspectDomainRuleConfiguration("badexample.com", rules, nil)
	if len(boundary["matches"].([]map[string]any)) != 1 {
		t.Fatal("domain suffix crossed a label boundary")
	}
}
