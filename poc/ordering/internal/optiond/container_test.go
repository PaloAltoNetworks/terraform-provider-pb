// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package optiond

import (
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

func list(vals ...attr.Value) types.List { return types.ListValueMust(entryType, vals) }

func rule(name string, pos int64) attr.Value {
	return entryValue("0RL"+name, name, "web", kindRule, pos)
}

// unknownItem is an element as validation first sees it: the referenced
// resource is not evaluated yet, only the position literal is known.
func unknownItem(pos int64) attr.Value {
	return types.ObjectValueMust(entryType.AttrTypes, map[string]attr.Value{
		"id": types.ObjectUnknown(itemType.AttrTypes), "position": types.Int64Value(pos),
	})
}

func summaries(ds []diag.Diagnostic) string {
	var out []string
	for _, d := range ds {
		out = append(out, d.Summary()+": "+d.Detail())
	}
	return strings.Join(out, "\n")
}

func TestValidate(t *testing.T) {
	cases := []struct {
		name          string
		items         types.List
		kinds         []string
		wantErr, warn string
	}{
		{name: "in order", items: list(rule("a", 10), rule("b", 20))},
		{
			name:  "out of order is only a warning",
			items: list(rule("a", 20), rule("b", 10)),
			warn:  `Items not written in position order: element 1 ("b") (position 10) is written after element 0 ("a") (position 20)`,
		},
		{
			name:  "out of order before references are known",
			items: list(unknownItem(20), unknownItem(10)),
			warn:  `element 1 (position 10) is written after element 0 (position 20)`,
		},
		{name: "position used twice", items: list(rule("a", 10), rule("b", 10)), wantErr: "Position used twice"},
		{name: "position below one", items: list(rule("a", 0)), wantErr: "positions start at 1"},
		{name: "item listed twice", items: list(rule("a", 10), rule("a", 20)), wantErr: "are the same item"},
		{
			name:    "section in a section",
			items:   list(entryValue("0SRs", "s", "web", kindSection, 10)),
			kinds:   []string{kindRule},
			wantErr: `element 0 ("s") is a section, but this container holds only rules`,
		},
		{
			name:    "item of another policy",
			items:   list(entryValue("0RLx", "x", "other", kindRule, 10)),
			wantErr: `belongs to policy "other", not "web"`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			kinds := tc.kinds
			if kinds == nil {
				kinds = []string{kindRule, kindSection}
			}
			d := validate(tc.items, types.StringValue("web"), kinds...)
			errs, warns := summaries(d.Errors()), summaries(d.Warnings())
			if tc.wantErr == "" && errs != "" {
				t.Errorf("unexpected error: %s", errs)
			}
			if tc.wantErr != "" && !strings.Contains(errs, tc.wantErr) {
				t.Errorf("want error containing %q, got %q", tc.wantErr, errs)
			}
			if tc.warn == "" && warns != "" {
				t.Errorf("unexpected warning: %s", warns)
			}
			if tc.warn != "" && !strings.Contains(warns, tc.warn) {
				t.Errorf("want warning containing %q, got %q", tc.warn, warns)
			}
		})
	}
}
