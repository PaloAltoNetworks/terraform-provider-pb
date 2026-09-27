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

func block(t *testing.T, b schema.Block, name string) schema.ListNestedBlock {
	t.Helper()
	nb, ok := b.(schema.ListNestedBlock)
	if !ok {
		t.Fatalf("%s is %T, expected ListNestedBlock", name, b)
	}
	return nb
}

func TestSchemaShape(t *testing.T) {
	s := pp.Schema(context.Background())

	rule := block(t, s.Blocks["rule"], "rule")
	section := block(t, s.Blocks["section"], "section")

	// Membership is the nesting and the type is the block name, so neither can
	// be stated — or got wrong.
	for _, gone := range []string{"type", "section_id"} {
		if _, ok := rule.NestedObject.Attributes[gone]; ok {
			t.Errorf("rule block still has %q: it is implied by the block itself", gone)
		}
	}

	// A section holds rules of exactly the same shape as a top-level one.
	nested := block(t, section.NestedObject.Blocks["rule"], "section.rule")
	for _, attr := range []string{"priority", "id"} {
		if _, ok := nested.NestedObject.Attributes[attr]; !ok {
			t.Errorf("nested rule block has no %q", attr)
		}
		if !rule.NestedObject.Attributes[attr].IsRequired() {
			t.Errorf("rule.%s must be Required", attr)
		}
	}

	// One numbering across both block types.
	if !section.NestedObject.Attributes["priority"].IsRequired() {
		t.Error("section.priority must be Required: sections take a slot in the same run as rules")
	}
}
