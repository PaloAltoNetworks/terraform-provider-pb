// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package main

import (
	"testing"
)

// The sign-in rule is the reference: it has all three shapes at the top level —
// Required, Optional+Computed, and Computed alone — so it pins down what gets a
// helper and what does not.
func TestPlanAttributes(t *testing.T) {
	got, err := planAttributes("../../internal/generated/resource_sign_in_rule", "SignInRule")
	if err != nil {
		t.Fatalf("planAttributes: %v", err)
	}

	want := []attribute{
		{Name: "description", Field: "Description", Type: "types.String"},
		{Name: "positioning", Field: "Positioning", Type: "gen.PositioningValue"},
		{Name: "scope", Field: "Scope", Type: "gen.ScopeValue"},
	}

	if len(got) != len(want) {
		t.Fatalf("got %d attributes %v, want %d %v", len(got), got, len(want), want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("attribute %d: got %+v, want %+v", i, got[i], want[i])
		}
	}
}

// priority and section are Computed alone: the server reassigns both whenever a
// rule moves, and a helper holding either at its prior value plans a stale one
// that the apply then contradicts. id is Computed too, and belongs to
// UseStateForUnknown in schema.go rather than here.
func TestPlanAttributesSkipsServerOwned(t *testing.T) {
	got, err := planAttributes("../../internal/generated/resource_sign_in_rule", "SignInRule")
	if err != nil {
		t.Fatalf("planAttributes: %v", err)
	}

	for _, name := range []string{"id", "priority", "section", "action", "mode", "name"} {
		for _, a := range got {
			if a.Name == name {
				t.Errorf("%q should not get a plan helper", name)
			}
		}
	}
}

func TestPlanAttributesMissingPackage(t *testing.T) {
	if _, err := planAttributes("../../internal/generated/resource_nope", "Nope"); err == nil {
		t.Fatal("expected an error for a package that does not exist")
	}
}
