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

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/core"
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

func TestReconcile(t *testing.T) {
	t.Parallel()
	s := dryRunSchema()
	id := str("abc")
	none := nullOf(s, "note")

	tests := []struct {
		name                    string
		planned, resolved, read tftypes.Value
		want                    tftypes.Value
	}{
		{
			name:     "read equals plan",
			planned:  rawOf(t, s, fields{id, str("a"), none, trackingOf(s, str("on"), boolean(true))}),
			resolved: rawOf(t, s, fields{id, str("a"), none, trackingOf(s, str("on"), boolean(true))}),
			read:     rawOf(t, s, fields{id, str("a"), none, trackingOf(s, str("on"), boolean(true))}),
			want:     rawOf(t, s, fields{id, str("a"), none, trackingOf(s, str("on"), boolean(true))}),
		},
		{
			name:     "a configured object the server confirmed it does not store is kept",
			planned:  rawOf(t, s, fields{id, str("a"), none, trackingOf(s, str("on"), tftypes.NewValue(tftypes.Bool, nil))}),
			resolved: rawOf(t, s, fields{id, str("a"), none, nullOf(s, "tracking")}),
			read:     rawOf(t, s, fields{id, str("a"), none, nullOf(s, "tracking")}),
			want:     rawOf(t, s, fields{id, str("a"), none, trackingOf(s, str("on"), tftypes.NewValue(tftypes.Bool, nil))}),
		},
		{
			name:     "a configured false the server confirmed it omits is kept",
			planned:  rawOf(t, s, fields{id, str("a"), none, trackingOf(s, str("on"), boolean(false))}),
			resolved: rawOf(t, s, fields{id, str("a"), none, trackingOf(s, str("on"), tftypes.NewValue(tftypes.Bool, nil))}),
			read:     rawOf(t, s, fields{id, str("a"), none, trackingOf(s, str("on"), tftypes.NewValue(tftypes.Bool, nil))}),
			want:     rawOf(t, s, fields{id, str("a"), none, trackingOf(s, str("on"), boolean(false))}),
		},
		{
			name:     "a value the server rewrote as promised keeps the planned form",
			planned:  rawOf(t, s, fields{id, str("a"), none, trackingOf(s, str("on"), boolean(true))}),
			resolved: rawOf(t, s, fields{id, str("A"), none, trackingOf(s, str("on"), boolean(true))}),
			read:     rawOf(t, s, fields{id, str("A"), none, trackingOf(s, str("on"), boolean(true))}),
			want:     rawOf(t, s, fields{id, str("a"), none, trackingOf(s, str("on"), boolean(true))}),
		},
		{
			name:     "a read that differs from both is a real change and wins",
			planned:  rawOf(t, s, fields{id, str("a"), none, trackingOf(s, str("on"), boolean(false))}),
			resolved: rawOf(t, s, fields{id, str("a"), none, trackingOf(s, str("on"), tftypes.NewValue(tftypes.Bool, nil))}),
			read:     rawOf(t, s, fields{id, str("a"), none, trackingOf(s, str("on"), boolean(true))}),
			want:     rawOf(t, s, fields{id, str("a"), none, trackingOf(s, str("on"), boolean(true))}),
		},
		{
			name:     "an unknown planned id takes the read",
			planned:  rawOf(t, s, fields{unknownOf(s, "id"), str("a"), none, trackingOf(s, str("on"), boolean(true))}),
			resolved: rawOf(t, s, fields{id, str("a"), none, trackingOf(s, str("on"), boolean(true))}),
			read:     rawOf(t, s, fields{id, str("a"), none, trackingOf(s, str("on"), boolean(true))}),
			want:     rawOf(t, s, fields{id, str("a"), none, trackingOf(s, str("on"), boolean(true))}),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := core.Reconcile(tt.planned, tt.resolved, tt.read)
			if err != nil {
				t.Fatal(err)
			}
			if !got.Equal(tt.want) {
				t.Errorf("got %v\nwant %v", got, tt.want)
			}
		})
	}
}

// A set member the server stores in another form (an IP written without its prefix length): the
// members have no stable path, so Reconcile decides at the set. When the write's response and the read
// agree, the practitioner's form stays; when they disagree, the read wins and the change shows.
func TestReconcileKeepsAWrittenSetTheServerNormalised(t *testing.T) {
	t.Parallel()

	setOf := func(members ...string) tftypes.Value {
		values := make([]tftypes.Value, 0, len(members))
		for _, m := range members {
			values = append(values, str(m))
		}
		return tftypes.NewValue(tftypes.Set{ElementType: tftypes.String}, values)
	}
	obj := tftypes.Object{AttributeTypes: map[string]tftypes.Type{"ips": tftypes.Set{ElementType: tftypes.String}}}
	rule := func(ips tftypes.Value) tftypes.Value {
		return tftypes.NewValue(obj, map[string]tftypes.Value{"ips": ips})
	}

	tests := []struct {
		name                    string
		planned, resolved, read tftypes.Value
		want                    tftypes.Value
	}{
		{
			name:     "the server stored the written members in another form and said so",
			planned:  rule(setOf("8.8.8.8", "1.1.1.1/32")),
			resolved: rule(setOf("8.8.8.8/32", "1.1.1.1/32")),
			read:     rule(setOf("8.8.8.8/32", "1.1.1.1/32")),
			want:     rule(setOf("8.8.8.8", "1.1.1.1/32")),
		},
		{
			name:     "the response echoed the written form, so the read is a surprise and wins",
			planned:  rule(setOf("8.8.8.8")),
			resolved: rule(setOf("8.8.8.8")),
			read:     rule(setOf("8.8.8.8/32")),
			want:     rule(setOf("8.8.8.8/32")),
		},
		{
			name:     "someone added a member outside Terraform",
			planned:  rule(setOf("8.8.8.8")),
			resolved: rule(setOf("8.8.8.8/32")),
			read:     rule(setOf("8.8.8.8/32", "9.9.9.9/32")),
			want:     rule(setOf("8.8.8.8/32", "9.9.9.9/32")),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := core.Reconcile(tt.planned, tt.resolved, tt.read)
			if err != nil {
				t.Fatal(err)
			}
			if !got.Equal(tt.want) {
				t.Errorf("got %v\nwant %v", got, tt.want)
			}
		})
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
