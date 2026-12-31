// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package accessanddatasection

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/resource/schema"

	"github.com/PaloAltoNetworks/terraform-provider-prisma-browser/internal/core"
	gen "github.com/PaloAltoNetworks/terraform-provider-prisma-browser/internal/generated/resource_access_and_data_section"
)

// Schema is the generated schema plus overrides.
func Schema(ctx context.Context) schema.Schema {
	s := gen.AccessAndDataSectionResourceSchema(ctx)

	// id is assigned once and never changes. Not priority: the server reassigns
	// it whenever anything above the section moves.
	core.UseStateForUnknown(&s, "id")

	s.Attributes["items"] = schema.ListNestedAttribute{
		MarkdownDescription: "Every rule in the section, first evaluated first. A rule listed here that sits " +
			"elsewhere in the policy moves into the section. A rule in the section that is not listed, and " +
			"that this resource did not list before, is deleted on apply.",
		Required: true,
		NestedObject: schema.NestedAttributeObject{
			Attributes: map[string]schema.Attribute{
				"id": schema.StringAttribute{
					MarkdownDescription: "The rule id.",
					Required:            true,
				},
				"name": schema.StringAttribute{
					MarkdownDescription: "A label shown in the plan, so a moved rule can be told apart by more than " +
						"its id. Never sent to the API. Reference the rule's `name` to show its real name.",
					Required: true,
				},
			},
		},
	}

	return s
}
