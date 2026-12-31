// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package policypositions

import (
	"context"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/resource/schema"

	"github.com/PaloAltoNetworks/terraform-provider-prisma-browser/internal/core/testkit"
)

func TestSchema(t *testing.T) {
	t.Parallel()
	testkit.AssertSchema(t, Schema(context.Background()))
}

func TestSchemaShape(t *testing.T) {
	t.Parallel()
	s := Schema(context.Background())

	items, ok := s.Attributes["items"].(schema.ListNestedAttribute)
	if !ok {
		t.Fatalf("items is %T, want ListNestedAttribute: the order of the list is the order of the policy", s.Attributes["items"])
	}
	if !items.IsRequired() {
		t.Error("items must be Required")
	}
	for _, name := range []string{"type", "id", "name"} {
		a, ok := items.NestedObject.Attributes[name]
		if !ok {
			t.Errorf("items.%s is missing", name)
			continue
		}
		// name is Required, not Computed: a resolved name breaks a rename made in the same apply.
		if !a.IsRequired() || a.IsComputed() {
			t.Errorf("items.%s must be Required and not Computed", name)
		}
	}
}
