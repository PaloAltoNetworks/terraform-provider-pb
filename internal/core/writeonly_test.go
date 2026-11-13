// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package core_test

import (
	"testing"

	"github.com/hashicorp/terraform-plugin-framework-validators/setvalidator"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/core"
)

// generatedLike has the shapes the generated rule schema has: required and optional scalars, a
// computed default with a plan modifier, a computed-only id, a set with a size validator, and objects.
func generatedLike() map[string]schema.Attribute {
	return map[string]schema.Attribute{
		"id":     schema.StringAttribute{Computed: true, PlanModifiers: nil},
		"name":   schema.StringAttribute{Required: true, Description: "the name"},
		"mode":   schema.StringAttribute{Optional: true, Computed: true, Default: stringdefault.StaticString("on"), PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()}},
		"groups": schema.SetAttribute{Optional: true, Computed: true, ElementType: types.StringType, MarkdownDescription: "the groups", Validators: []validator.Set{setvalidator.SizeAtMost(1000)}},
		"tags":   schema.ListAttribute{Optional: true, ElementType: types.StringType},
		"scope": schema.SingleNestedAttribute{Optional: true, Computed: true, Attributes: map[string]schema.Attribute{
			"users":  schema.SetAttribute{Optional: true, Computed: true, ElementType: types.StringType},
			"is_any": schema.BoolAttribute{Optional: true, Computed: true},
		}},
		"selectors": schema.ListNestedAttribute{Optional: true, Computed: true, NestedObject: schema.NestedAttributeObject{Attributes: map[string]schema.Attribute{
			"css": schema.StringAttribute{Required: true},
		}}},
	}
}

func inlineList(attrs map[string]schema.Attribute) schema.Schema {
	return schema.Schema{Attributes: map[string]schema.Attribute{
		"rules": schema.ListNestedAttribute{
			Optional: true, WriteOnly: true,
			NestedObject: schema.NestedAttributeObject{Attributes: attrs},
		},
	}}
}

func TestWriteOnlyGivesASchemaTheFrameworkAccepts(t *testing.T) {
	if d := inlineList(generatedLike()).ValidateImplementation(t.Context()); !d.HasError() {
		t.Fatal("control: the generated shapes must be rejected under a write-only list, or the helper proves nothing")
	}
	if d := inlineList(core.WriteOnly(generatedLike())).ValidateImplementation(t.Context()); d.HasError() {
		t.Fatalf("got %v", d)
	}
}

func TestWriteOnlyRewritesWhatTheFrameworkForbids(t *testing.T) {
	got := core.WriteOnly(generatedLike())

	if _, ok := got["id"]; ok {
		t.Error("a computed-only attribute has no configuration and must be left out")
	}
	name, ok := got["name"].(schema.StringAttribute)
	if !ok || !name.Required || !name.WriteOnly || name.Description != "the name" {
		t.Errorf("a required attribute stays required and keeps its description: %+v", got["name"])
	}
	mode, ok := got["mode"].(schema.StringAttribute)
	if !ok || mode.Computed || mode.Default != nil || len(mode.PlanModifiers) != 0 || !mode.Optional || !mode.WriteOnly {
		t.Errorf("an optional computed attribute becomes plain optional: %+v", got["mode"])
	}

	groups, ok := got["groups"].(schema.ListAttribute)
	if !ok || !groups.WriteOnly || !groups.Optional || groups.Computed || groups.MarkdownDescription != "the groups" || len(groups.Validators) != 1 {
		t.Errorf("a set becomes a list with the same description and a size cap: %+v", got["groups"])
	}

	scope, ok := got["scope"].(schema.SingleNestedAttribute)
	if !ok || !scope.WriteOnly || scope.Computed {
		t.Fatalf("got %+v", got["scope"])
	}
	if _, ok := scope.Attributes["users"].(schema.ListAttribute); !ok {
		t.Errorf("a set nested in an object becomes a list too: %T", scope.Attributes["users"])
	}
	selectors, ok := got["selectors"].(schema.ListNestedAttribute)
	if !ok || !selectors.WriteOnly || selectors.Computed {
		t.Fatalf("got %+v", got["selectors"])
	}
	if css, ok := selectors.NestedObject.Attributes["css"].(schema.StringAttribute); !ok || !css.WriteOnly || !css.Required {
		t.Errorf("got %+v", selectors.NestedObject.Attributes["css"])
	}
}

func TestWriteOnlyLeavesItsSourceAlone(t *testing.T) {
	source := generatedLike()
	core.WriteOnly(source)

	scope, _ := source["scope"].(schema.SingleNestedAttribute)
	if !scope.Computed || scope.WriteOnly {
		t.Errorf("the source object changed: %+v", scope)
	}
	if _, ok := scope.Attributes["users"].(schema.SetAttribute); !ok {
		t.Errorf("the source's nested attributes changed: %T", scope.Attributes["users"])
	}
	if _, ok := source["id"]; !ok {
		t.Error("the source lost an attribute")
	}
}

func TestWriteOnlyPanicsOnASetOfNestedAttributes(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Error("a set of nested attributes cannot be write-only and must panic")
		}
	}()
	core.WriteOnly(map[string]schema.Attribute{
		"things": schema.SetNestedAttribute{Optional: true, NestedObject: schema.NestedAttributeObject{Attributes: map[string]schema.Attribute{
			"x": schema.StringAttribute{Optional: true},
		}}},
	})
}

var (
	stringSet = tftypes.Set{ElementType: tftypes.String}
	userType  = tftypes.Object{AttributeTypes: map[string]tftypes.Type{"users": stringSet, "is_any": tftypes.Bool}}
	ruleType  = tftypes.Object{AttributeTypes: map[string]tftypes.Type{
		"id": tftypes.String, "name": tftypes.String, "scope": userType, "groups": stringSet,
	}}
	inlineUserType = tftypes.Object{AttributeTypes: map[string]tftypes.Type{
		"users": tftypes.List{ElementType: tftypes.String}, "is_any": tftypes.Bool,
	}}
	inlineRuleType = tftypes.Object{AttributeTypes: map[string]tftypes.Type{
		"tf_name": tftypes.String, "position": tftypes.Number, "name": tftypes.String,
		"scope": inlineUserType, "groups": tftypes.List{ElementType: tftypes.String},
	}}
)

func strList(vals ...string) tftypes.Value {
	out := make([]tftypes.Value, len(vals))
	for i, v := range vals {
		out[i] = tftypes.NewValue(tftypes.String, v)
	}
	return tftypes.NewValue(tftypes.List{ElementType: tftypes.String}, out)
}

func strSet(vals ...string) tftypes.Value {
	out := make([]tftypes.Value, len(vals))
	for i, v := range vals {
		out[i] = tftypes.NewValue(tftypes.String, v)
	}
	return tftypes.NewValue(stringSet, out)
}

func TestConvertRawReadsAnInlineRuleAsTheGeneratedType(t *testing.T) {
	inline := tftypes.NewValue(inlineRuleType, map[string]tftypes.Value{
		"tf_name":  tftypes.NewValue(tftypes.String, "github"),
		"position": tftypes.NewValue(tftypes.Number, 10),
		"name":     tftypes.NewValue(tftypes.String, "GitHub"),
		"scope": tftypes.NewValue(inlineUserType, map[string]tftypes.Value{
			"users": strList("a", "b", "a"), "is_any": tftypes.NewValue(tftypes.Bool, nil),
		}),
		"groups": tftypes.NewValue(tftypes.List{ElementType: tftypes.String}, nil),
	})
	want := tftypes.NewValue(ruleType, map[string]tftypes.Value{
		"id":   tftypes.NewValue(tftypes.String, nil),
		"name": tftypes.NewValue(tftypes.String, "GitHub"),
		"scope": tftypes.NewValue(userType, map[string]tftypes.Value{
			"users": strSet("a", "b"), "is_any": tftypes.NewValue(tftypes.Bool, nil),
		}),
		"groups": tftypes.NewValue(stringSet, nil),
	})

	got, err := core.ConvertRaw(inline, ruleType)
	if err != nil {
		t.Fatal(err)
	}
	if !got.Equal(want) {
		t.Errorf("tf_name and position are dropped, id is null, lists are sets without repeats.\ngot  %v\nwant %v", got, want)
	}
}

func TestConvertRawKeepsNullAndUnknown(t *testing.T) {
	for name, v := range map[string]tftypes.Value{
		"null object":    tftypes.NewValue(inlineUserType, nil),
		"unknown object": tftypes.NewValue(inlineUserType, tftypes.UnknownValue),
	} {
		got, err := core.ConvertRaw(v, userType)
		if err != nil || !got.Type().Equal(userType) || got.IsNull() != v.IsNull() || got.IsKnown() != v.IsKnown() {
			t.Errorf("%s: got %v, %v", name, got, err)
		}
	}

	withUnknown := tftypes.NewValue(inlineUserType, map[string]tftypes.Value{
		"users":  tftypes.NewValue(tftypes.List{ElementType: tftypes.String}, tftypes.UnknownValue),
		"is_any": tftypes.NewValue(tftypes.Bool, true),
	})
	got, err := core.ConvertRaw(withUnknown, userType)
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]tftypes.Value
	if err := got.As(&fields); err != nil || fields["users"].IsKnown() || !fields["users"].Type().Equal(stringSet) {
		t.Errorf("an unknown list stays unknown, as a set: %v", got)
	}
}

func TestConvertRawRejectsATypeItCannotConvert(t *testing.T) {
	if _, err := core.ConvertRaw(tftypes.NewValue(tftypes.String, "x"), tftypes.Bool); err == nil {
		t.Error("a string is not a bool")
	}
	if _, err := core.ConvertRaw(tftypes.NewValue(tftypes.String, "x"), userType); err == nil {
		t.Error("a string is not an object")
	}
}
