// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package provider_test

import (
	"fmt"
	"sort"
	"strings"
)

// An HCL builder for option B. A test describes the policy as a tree,
//
//	policyB(e, nil, "allow_admins", sec("engineering", "github", "ssh"), "default_deny")
//
// and gets one orderpoc_rule_b per rule, one orderpoc_section_b per section and
// one orderpoc_policy_order_b, all wired by reference. Every rule is an allow
// rule unless its name starts with "block_" or ends with "_deny".

type secB struct {
	name  string
	rules []string
}

func sec(name string, rules ...string) secB { return secB{name, rules} }

type bOpts struct {
	// Rules declared as resources but listed by no container.
	extraRules []string
	// Per-rule action overrides.
	actions map[string]string
	// Raw HCL appended as is.
	extra string
}

func actionOf(o bOpts, name string) string {
	if a, ok := o.actions[name]; ok {
		return a
	}
	if strings.HasPrefix(name, "block_") || strings.HasSuffix(name, "_deny") {
		return "block"
	}
	return "allow"
}

func policyB(e env, o *bOpts, top ...any) string {
	if o == nil {
		o = &bOpts{}
	}
	var b strings.Builder
	b.WriteString(e.provider())
	rules := map[string]bool{}
	for _, it := range top {
		switch v := it.(type) {
		case string:
			rules[v] = true
		case secB:
			for _, r := range v.rules {
				rules[r] = true
			}
		}
	}
	for _, r := range o.extraRules {
		rules[r] = true
	}
	names := make([]string, 0, len(rules))
	for r := range rules {
		names = append(names, r)
	}
	sort.Strings(names)
	for _, r := range names {
		fmt.Fprintf(&b, "resource \"orderpoc_rule_b\" %q {\n  policy = \"web\"\n  name   = %q\n  action = %q\n}\n", r, r, actionOf(*o, r))
	}

	var labels, order []string
	for _, it := range top {
		switch v := it.(type) {
		case string:
			labels = append(labels, fmt.Sprintf("    %s = orderpoc_rule_b.%s.id\n", v, v))
			order = append(order, fmt.Sprintf("%q", v))
		case secB:
			var rl, ro []string
			for _, r := range v.rules {
				rl = append(rl, fmt.Sprintf("    %s = orderpoc_rule_b.%s.id\n", r, r))
				ro = append(ro, fmt.Sprintf("%q", r))
			}
			fmt.Fprintf(&b, "resource \"orderpoc_section_b\" %q {\n  policy = \"web\"\n  name   = %q\n  rules = {\n%s  }\n  order = [%s]\n}\n",
				v.name, v.name, strings.Join(rl, ""), strings.Join(ro, ", "))
			labels = append(labels, fmt.Sprintf("    %s = orderpoc_section_b.%s.id\n", v.name, v.name))
			order = append(order, fmt.Sprintf("%q", v.name))
		}
	}
	fmt.Fprintf(&b, "resource \"orderpoc_policy_order_b\" \"web\" {\n  policy = \"web\"\n  items = {\n%s  }\n  order = [%s]\n}\n",
		strings.Join(labels, ""), strings.Join(order, ", "))
	b.WriteString(o.extra)
	return b.String()
}
