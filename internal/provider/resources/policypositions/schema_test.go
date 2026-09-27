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

// blockAttr resolves an attribute inside the repeated position block. testkit's
// helper walks attributes only, and this one is a block.
func blockAttr(t *testing.T, s schema.Schema, name string) schema.Attribute {
	t.Helper()
	b, ok := s.Blocks["position"].(schema.ListNestedBlock)
	if !ok {
		t.Fatalf("position is %T, expected ListNestedBlock", s.Blocks["position"])
	}
	a, ok := b.NestedObject.Attributes[name]
	if !ok {
		t.Fatalf("position block has no attribute %q", name)
	}
	return a
}

func TestSchemaFlags(t *testing.T) {
	s := pp.Schema(context.Background())

	if _, ok := s.Attributes["positions"]; ok {
		t.Error("positions is still an attribute: it must be a repeated position block")
	}
	if !blockAttr(t, s, "priority").IsRequired() {
		t.Error("priority must be Required: it is what orders the managed set")
	}

	// section_id must stay Optional and never become Computed. A top-level rule
	// has no section and the API returns null; Computed would let the server
	// supply a value, and null would stop meaning "top level".
	sectionID := blockAttr(t, s, "section_id")
	if sectionID.IsComputed() {
		t.Error("positions.section_id must not be Computed: null has to keep meaning top level")
	}
	if !sectionID.IsOptional() {
		t.Error("positions.section_id must be Optional")
	}

	// policy_type identifies the resource, so it cannot be edited in place.
	if !testkit.Attribute(t, s, "policy_type").IsRequired() {
		t.Error("policy_type must be Required")
	}
}
