// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package policypositions_test

import (
	"context"
	"testing"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/core/testkit"
	pp "github.com/PaloAltoNetworks/terraform-provider-pb/internal/provider/resources/policypositions"
)

func TestSchemaLint(t *testing.T) {
	testkit.AssertSchema(t, pp.Schema(context.Background()))
}

func TestSchemaFlags(t *testing.T) {
	s := pp.Schema(context.Background())

	// section_id must stay Optional and never become Computed. A top-level rule
	// has no section and the API returns null; Computed would let the server
	// supply a value, and null would stop meaning "top level".
	sectionID := testkit.Attribute(t, s, "positions.section_id")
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
