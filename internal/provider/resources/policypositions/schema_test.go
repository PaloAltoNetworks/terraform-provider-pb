// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package policypositions_test

import (
	"context"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/resource/schema"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/core/testkit"
	pp "github.com/PaloAltoNetworks/terraform-provider-pb/internal/provider/resources/policypositions"
)

func TestSchemaLint(t *testing.T) {
	testkit.AssertSchema(t, pp.Schema(context.Background()))
}

// rule is a set so an insertion does not shift every later block; section is a
// list so a nested change renders in place instead of as remove-and-re-add.
func ruleSet(t *testing.T, b schema.Block, name string) schema.SetNestedBlock {
	t.Helper()
	nb, ok := b.(schema.SetNestedBlock)
	if !ok {
		t.Fatalf("%s is %T, expected SetNestedBlock", name, b)
	}
	return nb
}

func sectionList(t *testing.T, b schema.Block) schema.ListNestedBlock {
	t.Helper()
	nb, ok := b.(schema.ListNestedBlock)
	if !ok {
		t.Fatalf("section is %T, expected ListNestedBlock", b)
	}
	return nb
}

func TestSchemaShape(t *testing.T) {
	s := pp.Schema(context.Background())

	rule := ruleSet(t, s.Blocks["rule"], "rule")
	section := sectionList(t, s.Blocks["section"])

	// Membership is the nesting and the type is the block name, so neither can
	// be stated — or got wrong.
	for _, gone := range []string{"type", "section_id"} {
		if _, ok := rule.NestedObject.Attributes[gone]; ok {
			t.Errorf("rule block still has %q: it is implied by the block itself", gone)
		}
	}

	// A section holds rules of exactly the same shape as a top-level one.
	nested := ruleSet(t, section.NestedObject.Blocks["rule"], "section.rule")
	for _, attr := range []string{"priority", "id"} {
		if _, ok := nested.NestedObject.Attributes[attr]; !ok {
			t.Errorf("nested rule block has no %q", attr)
		}
		if !rule.NestedObject.Attributes[attr].IsRequired() {
			t.Errorf("rule.%s must be Required", attr)
		}
	}

	// The description is the practitioner's label: optional, and never computed,
	// because the API has no such field to fill it in from.
	nestedAttrs := nested.NestedObject.Attributes
	for name, attrs := range map[string]map[string]schema.Attribute{
		"rule":         rule.NestedObject.Attributes,
		"section":      section.NestedObject.Attributes,
		"section.rule": nestedAttrs,
	} {
		d, ok := attrs["description"]
		if !ok {
			t.Errorf("%s block has no description", name)
			continue
		}
		if !d.IsOptional() || d.IsRequired() || d.IsComputed() {
			t.Errorf("%s.description must be Optional only", name)
		}
	}

	// One numbering across both block types.
	if !section.NestedObject.Attributes["priority"].IsRequired() {
		t.Error("section.priority must be Required: sections take a slot in the same run as rules")
	}
}
