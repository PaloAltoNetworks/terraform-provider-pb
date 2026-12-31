// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package core_test

import (
	"context"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-go/tftypes"

	"github.com/PaloAltoNetworks/terraform-provider-prisma-browser/internal/core"
)

func dryRunSchema() schema.Schema {
	return schema.Schema{Attributes: map[string]schema.Attribute{
		"id":   schema.StringAttribute{Computed: true},
		"name": schema.StringAttribute{Required: true},
		"note": schema.StringAttribute{Optional: true},
		"tracking": schema.SingleNestedAttribute{
			Optional: true,
			Computed: true,
			Attributes: map[string]schema.Attribute{
				"level": schema.StringAttribute{Optional: true, Computed: true},
				"flag":  schema.BoolAttribute{Optional: true, Computed: true},
			},
		},
	}}
}

type fields struct {
	id, name, note, tracking tftypes.Value
}

func rawOf(t *testing.T, s schema.Schema, f fields) tftypes.Value {
	t.Helper()
	typ, ok := s.Type().TerraformType(context.Background()).(tftypes.Object)
	if !ok {
		t.Fatal("the schema does not describe an object")
	}
	return tftypes.NewValue(typ, map[string]tftypes.Value{
		"id": f.id, "name": f.name, "note": f.note, "tracking": f.tracking,
	})
}

func trackingOf(s schema.Schema, level, flag tftypes.Value) tftypes.Value {
	typ := s.Attributes["tracking"].GetType().TerraformType(context.Background())
	return tftypes.NewValue(typ, map[string]tftypes.Value{"level": level, "flag": flag})
}

func unknownOf(s schema.Schema, name string) tftypes.Value {
	return tftypes.NewValue(s.Attributes[name].GetType().TerraformType(context.Background()), tftypes.UnknownValue)
}

func nullOf(s schema.Schema, name string) tftypes.Value {
	return tftypes.NewValue(s.Attributes[name].GetType().TerraformType(context.Background()), nil)
}

func str(v string) tftypes.Value   { return tftypes.NewValue(tftypes.String, v) }
func boolean(v bool) tftypes.Value { return tftypes.NewValue(tftypes.Bool, v) }

func merge(t *testing.T, s schema.Schema, config, plan, resolved tftypes.Value) (tftypes.Value, diag.Diagnostics) {
	t.Helper()
	var diags diag.Diagnostics
	p := tfsdk.Plan{Schema: s, Raw: plan}
	core.MergeResolved(context.Background(), tfsdk.Config{Schema: s, Raw: config}, &p, resolved, &diags)
	return p.Raw, diags
}

func attr(t *testing.T, v tftypes.Value, path ...string) tftypes.Value {
	t.Helper()
	p := tftypes.NewAttributePath()
	for _, step := range path {
		p = p.WithAttributeName(step)
	}
	got, _, err := tftypes.WalkAttributePath(v, p)
	if err != nil {
		t.Fatalf("walking %v: %v", path, err)
	}
	value, ok := got.(tftypes.Value)
	if !ok {
		t.Fatalf("walking %v: got %T, want a tftypes.Value", path, got)
	}
	return value
}

func TestMergeResolvedFillsUnconfiguredComputedParent(t *testing.T) {
	t.Parallel()
	s := dryRunSchema()

	config := rawOf(t, s, fields{nullOf(s, "id"), str("a"), nullOf(s, "note"), nullOf(s, "tracking")})
	plan := rawOf(t, s, fields{unknownOf(s, "id"), str("a"), nullOf(s, "note"), unknownOf(s, "tracking")})
	resolved := rawOf(t, s, fields{str("abc"), str("a"), nullOf(s, "note"), trackingOf(s, str("on"), boolean(true))})

	got, diags := merge(t, s, config, plan, resolved)

	if diags.HasError() || len(diags) != 0 {
		t.Fatalf("unexpected diagnostics: %v", diags)
	}
	if want := trackingOf(s, str("on"), boolean(true)); !attr(t, got, "tracking").Equal(want) {
		t.Errorf("tracking = %v, want %v", attr(t, got, "tracking"), want)
	}
	if !attr(t, got, "id").Equal(str("abc")) {
		t.Errorf("id = %v, want abc", attr(t, got, "id"))
	}
}

func TestMergeResolvedFillsOnlyTheNullChildOfAConfiguredParent(t *testing.T) {
	t.Parallel()
	s := dryRunSchema()

	config := rawOf(t, s, fields{nullOf(s, "id"), str("a"), nullOf(s, "note"), trackingOf(s, str("enhanced"), tftypes.NewValue(tftypes.Bool, nil))})
	plan := rawOf(t, s, fields{unknownOf(s, "id"), str("a"), nullOf(s, "note"), trackingOf(s, str("enhanced"), tftypes.NewValue(tftypes.Bool, tftypes.UnknownValue))})
	resolved := rawOf(t, s, fields{str("abc"), str("a"), nullOf(s, "note"), trackingOf(s, str("enhanced"), boolean(false))})

	got, diags := merge(t, s, config, plan, resolved)

	if len(diags) != 0 {
		t.Fatalf("unexpected diagnostics: %v", diags)
	}
	if want := trackingOf(s, str("enhanced"), boolean(false)); !attr(t, got, "tracking").Equal(want) {
		t.Errorf("tracking = %v, want %v", attr(t, got, "tracking"), want)
	}
}

func TestMergeResolvedNeverTouchesConfiguredValues(t *testing.T) {
	t.Parallel()
	s := dryRunSchema()

	config := rawOf(t, s, fields{nullOf(s, "id"), str("a"), nullOf(s, "note"), nullOf(s, "tracking")})
	plan := rawOf(t, s, fields{unknownOf(s, "id"), str("a"), nullOf(s, "note"), unknownOf(s, "tracking")})
	resolved := rawOf(t, s, fields{str("abc"), str("normalised"), nullOf(s, "note"), unknownOf(s, "tracking")})

	got, diags := merge(t, s, config, plan, resolved)

	if !attr(t, got, "name").Equal(str("a")) {
		t.Errorf("name = %v, want the configured a", attr(t, got, "name"))
	}
	if len(diags) != 0 {
		t.Fatalf("want no diagnostics: a rewritten configured value is accepted, got %v", diags)
	}
}

func TestMergeResolvedLeavesOptionalOnlyAttributesNull(t *testing.T) {
	t.Parallel()
	s := dryRunSchema()

	config := rawOf(t, s, fields{nullOf(s, "id"), str("a"), nullOf(s, "note"), nullOf(s, "tracking")})
	plan := rawOf(t, s, fields{unknownOf(s, "id"), str("a"), nullOf(s, "note"), unknownOf(s, "tracking")})
	resolved := rawOf(t, s, fields{str("abc"), str("a"), str("server wrote this"), unknownOf(s, "tracking")})

	got, _ := merge(t, s, config, plan, resolved)

	if !attr(t, got, "note").IsNull() {
		t.Errorf("note = %v, want null", attr(t, got, "note"))
	}
}

func TestMergeResolvedKeepsUnknownWhenResolvedIsUnknown(t *testing.T) {
	t.Parallel()
	s := dryRunSchema()

	config := rawOf(t, s, fields{nullOf(s, "id"), str("a"), nullOf(s, "note"), nullOf(s, "tracking")})
	plan := rawOf(t, s, fields{unknownOf(s, "id"), str("a"), nullOf(s, "note"), unknownOf(s, "tracking")})
	resolved := rawOf(t, s, fields{unknownOf(s, "id"), str("a"), nullOf(s, "note"), trackingOf(s, str("on"), boolean(true))})

	got, _ := merge(t, s, config, plan, resolved)

	if attr(t, got, "id").IsKnown() {
		t.Errorf("id = %v, want unknown", attr(t, got, "id"))
	}
}

// A configured default the server does not store, such as an inactive clipboard direction: the plan
// keeps it as written, and its unconfigured children plan null rather than unknown, so the apply has
// nothing left to fill in.
func TestMergeResolvedKeepsAConfiguredObjectThatResolvesToNothing(t *testing.T) {
	t.Parallel()
	s := dryRunSchema()

	config := rawOf(t, s, fields{nullOf(s, "id"), str("a"), nullOf(s, "note"), trackingOf(s, str("on"), tftypes.NewValue(tftypes.Bool, nil))})
	plan := rawOf(t, s, fields{unknownOf(s, "id"), str("a"), nullOf(s, "note"), trackingOf(s, str("on"), tftypes.NewValue(tftypes.Bool, tftypes.UnknownValue))})
	resolved := rawOf(t, s, fields{str("abc"), str("a"), nullOf(s, "note"), nullOf(s, "tracking")})

	got, diags := merge(t, s, config, plan, resolved)

	if len(diags) != 0 {
		t.Fatalf("want no diagnostics, got %v", diags)
	}
	want := trackingOf(s, str("on"), tftypes.NewValue(tftypes.Bool, nil))
	if !attr(t, got, "tracking").Equal(want) {
		t.Errorf("tracking = %v, want %v: configured level kept, unconfigured flag null", attr(t, got, "tracking"), want)
	}
}

func TestMarkUnknownMarksOnlyTheValueAtThePath(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	s := dryRunSchema()
	raw := tftypes.NewValue(s.Type().TerraformType(ctx), map[string]tftypes.Value{
		"id":       tftypes.NewValue(tftypes.String, "<computed>"),
		"name":     tftypes.NewValue(tftypes.String, "example"),
		"note":     tftypes.NewValue(tftypes.String, nil),
		"tracking": tftypes.NewValue(s.Attributes["tracking"].GetType().TerraformType(ctx), nil),
	})

	got, err := core.MarkUnknown(raw, tftypes.NewAttributePath().WithAttributeName("id"))
	if err != nil {
		t.Fatal(err)
	}

	var attrs map[string]tftypes.Value
	if err := got.As(&attrs); err != nil {
		t.Fatal(err)
	}
	if attrs["id"].IsKnown() {
		t.Errorf("id = %v, want unknown", attrs["id"])
	}
	if !attrs["name"].Equal(tftypes.NewValue(tftypes.String, "example")) {
		t.Errorf("name = %v, want it untouched", attrs["name"])
	}
	if !attrs["note"].IsNull() || !attrs["tracking"].IsNull() {
		t.Errorf("note = %v and tracking = %v, want them untouched", attrs["note"], attrs["tracking"])
	}
}
