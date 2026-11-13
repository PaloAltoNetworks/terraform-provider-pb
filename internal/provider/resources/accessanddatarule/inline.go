// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package accessanddatarule

import (
	"context"
	"fmt"
	"sync"

	"github.com/hashicorp/terraform-plugin-framework-validators/int64validator"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/core"
	gen "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/resource_access_and_data_rule"
	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/provider/client"
)

// An inline rule is a rule written inside a container, a policy's `items` or a section's `rules`,
// instead of as a resource of its own. It is the rule schema without its id, plus two attributes that
// exist only in Terraform: tf_name, its identity within the container, and position, its place in it.
//
// Everything about a rule in this package is written for a rule that is a resource: the schema, the
// model, the request, the dry run. The inline rule reuses all of it. What a container's configuration
// holds is converted to the rule's own model (modelFromRaw), and what is planned or stored for it,
// its content, is that model without the id (contentFromRaw). The container keeps the id and the
// position beside the content, in `placements`.

// The attributes only an inline rule has.
const (
	InlineNameAttribute     = "tf_name"
	InlinePositionAttribute = "position"
)

// InlineAttributes are the attributes of one rule written inline: write-only, because a container's
// list of rules is. See core.WriteOnly for what that changes in the rule schema.
func InlineAttributes(ctx context.Context) map[string]schema.Attribute {
	attrs := core.WriteOnly(Schema(ctx).Attributes)
	attrs[InlineNameAttribute] = schema.StringAttribute{
		MarkdownDescription: "The rule's name in Terraform, unique within its container. It is the rule's identity: renaming it " +
			"deletes the rule and creates a new one. The API does not know it; `name` is what the API and the UI show.",
		Required:   true,
		WriteOnly:  true,
		Validators: []validator.String{stringvalidator.LengthAtLeast(1)},
	}
	attrs[InlinePositionAttribute] = schema.Int64Attribute{
		MarkdownDescription: "Where the rule sits in its container, lowest first. Leave gaps (10, 20, 30) so that adding a rule renumbers " +
			"nothing. Only the order of the positions reaches the API.",
		Required:   true,
		WriteOnly:  true,
		Validators: []validator.Int64{int64validator.AtLeast(1)},
	}
	return attrs
}

// ruleShapes is what the conversions need of the rule schema, built once: the generated schema is
// large and every conversion needs its types.
type ruleShapes struct {
	schema         schema.Schema
	rawType        tftypes.Object
	contentType    types.ObjectType
	contentRawType tftypes.Object
}

var (
	shapesOnce sync.Once
	shapes     ruleShapes
)

func shapesOf(ctx context.Context) *ruleShapes {
	shapesOnce.Do(func() {
		s := Schema(ctx)
		rawType, _ := s.Type().TerraformType(ctx).(tftypes.Object)
		objectType, _ := s.Type().(types.ObjectType)

		contentAttrs := map[string]tftypes.Type{}
		for name, t := range rawType.AttributeTypes {
			if name != "id" {
				contentAttrs[name] = t
			}
		}
		contentTypes := map[string]attr.Type{}
		for name, t := range objectType.AttrTypes {
			if name != "id" {
				contentTypes[name] = t
			}
		}
		shapes = ruleShapes{
			schema:         s,
			rawType:        rawType,
			contentType:    types.ObjectType{AttrTypes: contentTypes},
			contentRawType: tftypes.Object{AttributeTypes: contentAttrs},
		}
	})
	return &shapes
}

// ContentType is the type of a rule's content in `placements`: the rule as the server stores it, without
// its id.
func ContentType(ctx context.Context) types.ObjectType { return shapesOf(ctx).contentType }

// modelFromRaw reads a rule's raw value into the rule model.
func modelFromRaw(ctx context.Context, raw tftypes.Value) (gen.AccessAndDataRuleModel, diag.Diagnostics) {
	var model gen.AccessAndDataRuleModel
	diags := tfsdk.Config{Schema: shapesOf(ctx).schema, Raw: raw}.Get(ctx, &model)
	return model, diags
}

// rawFromModel is the raw value of a rule model.
func rawFromModel(ctx context.Context, model gen.AccessAndDataRuleModel) (tftypes.Value, diag.Diagnostics) {
	s := shapesOf(ctx)
	holder := tfsdk.State{Schema: s.schema, Raw: tftypes.NewValue(s.rawType, nil)}
	diags := holder.Set(ctx, &model)
	return holder.Raw, diags
}

// ruleRawFromConfig converts a rule written inline to the raw value of the rule schema.
func ruleRawFromConfig(ctx context.Context, element types.Object) (tftypes.Value, error) {
	raw, err := element.ToTerraformValue(ctx)
	if err != nil {
		return tftypes.Value{}, err
	}
	return core.ConvertRaw(raw, shapesOf(ctx).rawType)
}

// contentFromRaw is a rule's content: its raw value without the id.
func contentFromRaw(ctx context.Context, raw tftypes.Value) (types.Object, diag.Diagnostics) {
	var diags diag.Diagnostics
	s := shapesOf(ctx)
	withoutID, err := core.ConvertRaw(raw, s.contentRawType)
	if err != nil {
		diags.AddError("Could not convert the rule to its content", err.Error())
		return types.ObjectNull(s.contentType.AttrTypes), diags
	}
	value, err := s.contentType.ValueFromTerraform(ctx, withoutID)
	if err != nil {
		diags.AddError("Could not convert the rule to its content", err.Error())
		return types.ObjectNull(s.contentType.AttrTypes), diags
	}
	content, ok := value.(types.Object)
	if !ok {
		diags.AddError("Could not convert the rule to its content", fmt.Sprintf("got %T", value))
		return types.ObjectNull(s.contentType.AttrTypes), diags
	}
	return content, diags
}

// rawFromContent is the raw value of a rule from its content and its id.
func rawFromContent(ctx context.Context, content types.Object, id types.String) (tftypes.Value, diag.Diagnostics) {
	var diags diag.Diagnostics
	raw, err := content.ToTerraformValue(ctx)
	if err != nil {
		diags.AddError("Could not read the rule's content", err.Error())
		return tftypes.Value{}, diags
	}
	withID, err := core.ConvertRaw(raw, shapesOf(ctx).rawType)
	if err != nil {
		diags.AddError("Could not read the rule's content", err.Error())
		return tftypes.Value{}, diags
	}
	model, d := modelFromRaw(ctx, withID)
	diags.Append(d...)
	if diags.HasError() {
		return tftypes.Value{}, diags
	}
	model.Id = id
	out, d := rawFromModel(ctx, model)
	diags.Append(d...)
	return out, diags
}

// ValidateInline runs the checks of a rule on a rule written inline. base is its path in the
// configuration, for example items[2].rule.
func ValidateInline(ctx context.Context, base path.Path, element types.Object) diag.Diagnostics {
	var diags diag.Diagnostics
	if element.IsNull() || element.IsUnknown() {
		return diags
	}
	raw, err := ruleRawFromConfig(ctx, element)
	if err != nil {
		diags.AddAttributeError(base, "Invalid rule", err.Error())
		return diags
	}
	model, d := modelFromRaw(ctx, raw)
	diags.Append(d...)
	if diags.HasError() {
		return diags
	}
	ValidateRuleAt(ctx, base, model, &diags)
	return diags
}

// Inline plans, writes and reads the rules of a container.
type Inline struct{ api API }

// NewInline returns the rules of a container, written through c.
func NewInline(c *client.Client) Inline { return Inline{api: API{http: c}} }
