// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package testkit

import (
	"context"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
)

// Plan builders for tests of a resource that plans from the server's dry run. They build the raw
// values Terraform hands ModifyPlan and Read, without a Terraform runtime.

// IsComputedAt reports whether the schema declares the attribute at path as Computed. A path the
// schema does not describe is not Computed.
func IsComputedAt(s schema.Schema, path *tftypes.AttributePath) bool {
	attr, err := s.AttributeAtTerraformPath(context.Background(), path)
	return err == nil && attr.IsComputed()
}

// ProposedPlan is what Terraform hands ModifyPlan on a create: the configuration, with every Computed
// attribute the configuration left null marked unknown.
func ProposedPlan(t *testing.T, s schema.Schema, config tftypes.Value) tftypes.Value {
	t.Helper()

	plan, err := tftypes.Transform(config, func(path *tftypes.AttributePath, value tftypes.Value) (tftypes.Value, error) {
		if len(path.Steps()) == 0 || !value.IsNull() {
			return value, nil
		}
		if !IsComputedAt(s, path) {
			return value, nil
		}
		return tftypes.NewValue(value.Type(), tftypes.UnknownValue), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return plan
}

// ProposedUpdatePlan is what Terraform hands ModifyPlan on an update: the configuration, with every
// Computed attribute the configuration left null carrying its prior-state value.
func ProposedUpdatePlan(t *testing.T, s schema.Schema, config, prior tftypes.Value) tftypes.Value {
	t.Helper()

	plan, err := tftypes.Transform(config, func(path *tftypes.AttributePath, value tftypes.Value) (tftypes.Value, error) {
		if len(path.Steps()) == 0 || !value.IsNull() {
			return value, nil
		}
		if !IsComputedAt(s, path) {
			return value, nil
		}
		if before, _, err := tftypes.WalkAttributePath(prior, path); err == nil {
			if v, ok := before.(tftypes.Value); ok && v.Type().Equal(value.Type()) {
				return v, nil
			}
		}
		return tftypes.NewValue(value.Type(), tftypes.UnknownValue), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return plan
}

// RawFrom converts a model (a pointer-free generated model value) into the raw value of schema s.
func RawFrom(t *testing.T, s schema.Schema, model any) tftypes.Value {
	t.Helper()
	holder := tfsdk.State{Schema: s}
	if diags := holder.Set(context.Background(), model); diags.HasError() {
		t.Fatal(diags)
	}
	return holder.Raw
}

// At reads the value at the attribute path made of steps, failing the test if it cannot be followed.
func At(t *testing.T, root tftypes.Value, steps ...string) tftypes.Value {
	t.Helper()
	path := tftypes.NewAttributePath()
	for _, step := range steps {
		path = path.WithAttributeName(step)
	}
	got, _, err := tftypes.WalkAttributePath(root, path)
	if err != nil {
		t.Fatalf("walking %v: %v", steps, err)
	}
	value, ok := got.(tftypes.Value)
	if !ok {
		t.Fatalf("walking %v: got %T, want a tftypes.Value", steps, got)
	}
	return value
}
