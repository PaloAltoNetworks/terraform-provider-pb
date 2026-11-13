// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package shared_test

import (
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/provider/shared"
)

var (
	ruleConfigType = types.ObjectType{AttrTypes: map[string]attr.Type{
		"tf_name": types.StringType, "position": types.Int64Type, "action": types.StringType,
	}}
	sectionConfigType = types.ObjectType{AttrTypes: map[string]attr.Type{
		"tf_name": types.StringType, "position": types.Int64Type, "name": types.StringType,
		"rules": types.ListType{ElemType: ruleConfigType},
	}}
	itemConfigType = types.ObjectType{AttrTypes: map[string]attr.Type{"rule": ruleConfigType, "section": sectionConfigType}}
	noRule         = types.ObjectNull(ruleConfigType.AttrTypes)
	noSection      = types.ObjectNull(sectionConfigType.AttrTypes)
)

func rule(name, action string, pos int64) types.Object {
	return ruleWith(types.StringValue(name), types.Int64Value(pos), action)
}

func ruleWith(name types.String, pos types.Int64, action string) types.Object {
	return types.ObjectValueMust(ruleConfigType.AttrTypes, map[string]attr.Value{
		"tf_name": name, "position": pos, "action": types.StringValue(action),
	})
}

func item(r, s types.Object) attr.Value {
	return types.ObjectValueMust(itemConfigType.AttrTypes, map[string]attr.Value{"rule": r, "section": s})
}

func ruleItem(name, action string, pos int64) attr.Value {
	return item(rule(name, action, pos), noSection)
}

func ruleList(rules ...types.Object) types.List {
	vals := make([]attr.Value, len(rules))
	for i, r := range rules {
		vals[i] = r
	}
	return types.ListValueMust(ruleConfigType, vals)
}

func section(name string, pos int64, rules ...types.Object) types.Object {
	return types.ObjectValueMust(sectionConfigType.AttrTypes, map[string]attr.Value{
		"tf_name": types.StringValue(name), "position": types.Int64Value(pos), "name": types.StringValue("Title of " + name),
		"rules": ruleList(rules...),
	})
}

func sectionItem(name string, pos int64, rules ...types.Object) attr.Value {
	return item(noRule, section(name, pos, rules...))
}

func items(vals ...attr.Value) types.List { return types.ListValueMust(itemConfigType, vals) }

func summaries(ds []diag.Diagnostic) string {
	var out []string
	for _, d := range ds {
		out = append(out, d.Summary()+": "+d.Detail())
	}
	return strings.Join(out, "\n")
}

func checkDiags(t *testing.T, d diag.Diagnostics, wantErr string) {
	t.Helper()
	errs := summaries(d.Errors())
	if wantErr == "" && errs != "" {
		t.Errorf("unexpected error: %s", errs)
	}
	if wantErr != "" && !strings.Contains(errs, wantErr) {
		t.Errorf("want error containing %q, got %q", wantErr, errs)
	}
	if w := summaries(d.Warnings()); w != "" {
		t.Errorf("unexpected warning: %s", w)
	}
}

func TestValidateOrderItems(t *testing.T) {
	both := item(rule("x", "allow", 10), section("s", 20))
	unknownName := item(ruleWith(types.StringUnknown(), types.Int64Value(20), "allow"), noSection)

	cases := []struct {
		name    string
		items   types.List
		wantErr string
	}{
		{name: "in order", items: items(ruleItem("a", "allow", 10), ruleItem("b", "allow", 20))},
		{
			name:    "out of order",
			items:   items(ruleItem("a", "allow", 20), ruleItem("b", "allow", 10)),
			wantErr: "Items out of order: \"b\" (position 10) is written after \"a\" (position 20)",
		},
		{
			name:    "the expected order is printed",
			items:   items(ruleItem("c", "allow", 30), ruleItem("a", "allow", 10), ruleItem("b", "allow", 20)),
			wantErr: "10 \"a\"\n  20 \"b\"\n  30 \"c\"",
		},
		{name: "a section is compared with the rules around it", items: items(sectionItem("s", 30), ruleItem("a", "allow", 10)), wantErr: "Items out of order"},
		{name: "an unknown name is not compared", items: items(ruleItem("a", "allow", 30), unknownName, ruleItem("c", "allow", 40))},
		{
			name:    "a known pair around an unknown name is still checked",
			items:   items(ruleItem("a", "allow", 30), unknownName, ruleItem("c", "allow", 10)),
			wantErr: "Items out of order",
		},
		{
			name: "an unknown position is skipped and the pair around it is checked",
			items: items(ruleItem("a", "allow", 30),
				item(ruleWith(types.StringValue("b"), types.Int64Unknown(), "allow"), noSection), ruleItem("c", "allow", 10)),
			wantErr: "Items out of order",
		},
		{name: "position used twice", items: items(ruleItem("a", "allow", 10), ruleItem("b", "allow", 10)), wantErr: "Position used twice"},
		{name: "position below one", items: items(ruleItem("a", "allow", 0)), wantErr: `"a" has position 0; positions start at 1`},
		{name: "one tf_name for two rules", items: items(ruleItem("a", "allow", 10), ruleItem("a", "block", 20)), wantErr: "tf_name used twice"},
		{name: "one tf_name for a rule and a section", items: items(ruleItem("a", "allow", 10), sectionItem("a", 20)), wantErr: `both named "a"`},
		{name: "a section with rules", items: items(sectionItem("s", 10, rule("a", "allow", 10), rule("b", "allow", 20)))},
		{name: "a section's rules are checked", items: items(sectionItem("s", 10, rule("a", "allow", 20), rule("b", "allow", 10))), wantErr: "Items out of order"},
		{name: "a tf_name used twice inside a section", items: items(sectionItem("s", 10, rule("a", "allow", 10), rule("a", "block", 20))), wantErr: "tf_name used twice"},
		{name: "a position used twice inside a section", items: items(sectionItem("s", 10, rule("a", "allow", 10), rule("b", "block", 10))), wantErr: "Position used twice"},
		{
			name:  "the same tf_name in two sections is fine",
			items: items(sectionItem("s", 10, rule("a", "allow", 10)), sectionItem("t", 20, rule("a", "allow", 10))),
		},
		{name: "an item that holds a rule and a section", items: items(both), wantErr: "Item must hold exactly one thing"},
		{name: "an item that holds nothing", items: items(item(noRule, noSection)), wantErr: "Item must hold exactly one thing"},
		{name: "no items", items: types.ListNull(itemConfigType)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) { checkDiags(t, shared.ValidateOrderItems(tc.items), tc.wantErr) })
	}
}

func TestValidateOrderRules(t *testing.T) {
	cases := []struct {
		name    string
		rules   types.List
		wantErr string
	}{
		{name: "in order", rules: ruleList(rule("a", "allow", 10), rule("b", "allow", 20))},
		{name: "out of order", rules: ruleList(rule("a", "allow", 20), rule("b", "allow", 10)), wantErr: "Items out of order"},
		{name: "position used twice", rules: ruleList(rule("a", "allow", 10), rule("b", "allow", 10)), wantErr: "Position used twice"},
		{name: "tf_name used twice", rules: ruleList(rule("a", "allow", 10), rule("a", "allow", 20)), wantErr: "tf_name used twice"},
		{name: "none", rules: types.ListNull(ruleConfigType)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) { checkDiags(t, shared.ValidateOrderRules(tc.rules), tc.wantErr) })
	}
}

func TestValidateOrderErrorsPointAtTheAttribute(t *testing.T) {
	d := shared.ValidateOrderItems(items(ruleItem("a", "allow", 10), sectionItem("s", 20, rule("x", "allow", 10), rule("y", "allow", 10))))
	errs := d.Errors()
	if len(errs) != 1 {
		t.Fatalf("got %v", summaries(errs))
	}
	withPath, ok := errs[0].(diag.DiagnosticWithPath)
	if !ok {
		t.Fatalf("want a diagnostic with a path, got %T", errs[0])
	}
	if got := withPath.Path().String(); got != "items[1].section.rules[1].position" {
		t.Errorf("got path %s", got)
	}
}
