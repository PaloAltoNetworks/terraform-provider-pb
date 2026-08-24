// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-framework/types/basetypes"
)

// Payload and response shapes for policy sections. The four families share the
// same schemas, so these are plain Go types with no framework values in them and
// are used by all four resources. Only the generated model types differ per
// family, and those stay in the per-resource files.

type sectionCreateBody struct {
	Name        string                  `json:"name"`
	Positioning *sectionPositioningBody `json:"positioning,omitempty"`
}

// sectionPatchBody is the PATCH payload. Both fields are optional: name is
// omitted when only a move is requested, positioning when only a rename is.
type sectionPatchBody struct {
	Name        *string                 `json:"name,omitempty"`
	Positioning *sectionPositioningBody `json:"positioning,omitempty"`
}

type sectionPositioningBody struct {
	Target sectionTargetBody `json:"target"`
}

type sectionTargetBody struct {
	Anchor    *sectionAnchorBody `json:"anchor,omitempty"`
	Position  string             `json:"position"`
	SectionId *string            `json:"sectionId,omitempty"`
}

type sectionAnchorBody struct {
	Id   string `json:"id"`
	Type string `json:"type"`
}

// sectionAPIResponse is the GET and POST body (SectionDetailed). metadata is
// ignored in the schema, so it is not decoded here either.
type sectionAPIResponse struct {
	Id       string `json:"id"`
	Name     string `json:"name"`
	Priority int64  `json:"priority"`
}

// The plan side of positioning. Same shape in all four generated packages, so it
// is read through basetypes.ObjectValue rather than a per-family type.
type sectionPositioningPlan struct {
	Target basetypes.ObjectValue `tfsdk:"target"`
}

type sectionTargetPlan struct {
	Anchor    basetypes.ObjectValue `tfsdk:"anchor"`
	Position  types.String          `tfsdk:"position"`
	SectionId types.String          `tfsdk:"section_id"`
}

type sectionAnchorPlan struct {
	Id    types.String `tfsdk:"id"`
	Type_ types.String `tfsdk:"type_"`
}

// sectionPositioningToBody converts the planned positioning into the payload.
// positioning is write-only — SectionDetailed never returns it — so this is only
// ever used on the request side.
func sectionPositioningToBody(ctx context.Context, o basetypes.ObjectValue, diags *diag.Diagnostics) *sectionPositioningBody {
	if o.IsNull() || o.IsUnknown() {
		return nil
	}

	var p sectionPositioningPlan
	diags.Append(o.As(ctx, &p, basetypes.ObjectAsOptions{})...)
	if p.Target.IsNull() || p.Target.IsUnknown() {
		return nil
	}

	var t sectionTargetPlan
	diags.Append(p.Target.As(ctx, &t, basetypes.ObjectAsOptions{})...)
	body := &sectionPositioningBody{
		Target: sectionTargetBody{Position: t.Position.ValueString()},
	}

	if !t.SectionId.IsNull() && !t.SectionId.IsUnknown() {
		v := t.SectionId.ValueString()
		body.Target.SectionId = &v
	}
	if !t.Anchor.IsNull() && !t.Anchor.IsUnknown() {
		var a sectionAnchorPlan
		diags.Append(t.Anchor.As(ctx, &a, basetypes.ObjectAsOptions{})...)
		body.Target.Anchor = &sectionAnchorBody{
			Id:   a.Id.ValueString(),
			Type: a.Type_.ValueString(),
		}
	}
	return body
}
