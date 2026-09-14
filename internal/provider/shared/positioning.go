// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package shared

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-framework/types/basetypes"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/core"
)

// Positioning places a rule relative to another rule or to a section. It is a
// write-only input: POST and PUT accept it, and the GET never returns it.
//
// Two consequences, both of which have bitten:
//
//   - It must not be Computed in the schema, at any level. Left Optional+
//     Computed, an unset positioning stays unknown after apply and Terraform
//     rejects the result. Resources call core.OptionalTree("positioning").
//
//   - State keeps whatever was configured, because StateFromAPI folds into the
//     plan and simply leaves the attribute alone. An import has no plan to fold
//     into, so positioning belongs in the resource's ImportIgnores.
//
// What the API *does* return is the priority the positioning produced. That is
// server-owned and recomputed on every move, so it must not be pinned to state.

// PositioningBody is the request payload.
type PositioningBody struct {
	Target TargetBody `json:"target"`
}

type TargetBody struct {
	Anchor    *AnchorBody `json:"anchor,omitempty"`
	Position  string      `json:"position"`
	SectionId *string     `json:"sectionId,omitempty"`
}

type AnchorBody struct {
	Id   string `json:"id"`
	Type string `json:"type"`
}

type positioningPlan struct {
	Target basetypes.ObjectValue `tfsdk:"target"`
}

type targetPlan struct {
	Anchor    basetypes.ObjectValue `tfsdk:"anchor"`
	Position  types.String          `tfsdk:"position"`
	SectionId types.String          `tfsdk:"section_id"`
}

type anchorPlan struct {
	Id types.String `tfsdk:"id"`
	// type_ carries the trailing underscore the code generator adds to escape a
	// Go keyword. It is one of the few places the implementation shows through
	// to practitioners; see KNOWN_ISSUES.md #12.
	Type types.String `tfsdk:"type_"`
}

// PositioningToBody converts a planned positioning into the request payload,
// returning nil when it is not configured.
func PositioningToBody(ctx context.Context, v basetypes.ObjectValue, diags *diag.Diagnostics) *PositioningBody {
	if v.IsNull() || v.IsUnknown() {
		return nil
	}

	var p positioningPlan
	diags.Append(v.As(ctx, &p, basetypes.ObjectAsOptions{})...)
	if diags.HasError() || p.Target.IsNull() || p.Target.IsUnknown() {
		return nil
	}

	var t targetPlan
	diags.Append(p.Target.As(ctx, &t, basetypes.ObjectAsOptions{})...)
	if diags.HasError() {
		return nil
	}

	body := &PositioningBody{Target: TargetBody{
		Position:  t.Position.ValueString(),
		SectionId: core.OptionalString(t.SectionId),
	}}

	if !t.Anchor.IsNull() && !t.Anchor.IsUnknown() {
		var a anchorPlan
		diags.Append(t.Anchor.As(ctx, &a, basetypes.ObjectAsOptions{})...)
		if diags.HasError() {
			return nil
		}
		body.Target.Anchor = &AnchorBody{
			Id:   a.Id.ValueString(),
			Type: a.Type.ValueString(),
		}
	}
	return body
}
