// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package accessanddatasection

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/core"
	gen "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/resource_access_and_data_section"
	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/provider/resources/accessanddatarule"
	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/provider/shared"
)

// placementTypes are the types of `placements`, whose rules have the content of an A&D rule.
func placementTypes(ctx context.Context) shared.PlacementTypes {
	return shared.NewPlacementTypes(accessanddatarule.ContentType(ctx))
}

// Schema is the generated schema, which has the section's name, plus what makes it a container of rules.
func Schema(ctx context.Context) schema.Schema {
	s := gen.AccessAndDataSectionResourceSchema(ctx)

	// id is assigned once and never changes.
	core.UseStateForUnknown(&s, "id")

	s.MarkdownDescription = "An access-and-data section and the rules in it. The section owns them: it creates, updates and " +
		"deletes what `rules` lists, puts them in the order of their positions in the same apply, and deletes any rule it holds " +
		"that `rules` does not list. Needs Terraform 1.11 or later, for write-only attributes, and the provider's " +
		"`policy_management.access_and_data` set to `sections`."

	s.Attributes["rules"] = schema.ListNestedAttribute{
		MarkdownDescription: "The section's rules, written inline, in the order of their `position`. Each is a rule as " +
			"`pb_access_and_data_rule` would take it, without `id`, plus `tf_name`, its name in Terraform, and `position`. " +
			"Write-only: Terraform reads it from the configuration and never stores it, so a plan shows `placements` instead.",
		Optional:  true,
		WriteOnly: true,
		NestedObject: schema.NestedAttributeObject{
			Attributes: accessanddatarule.InlineAttributes(ctx),
		},
	}
	s.Attributes["placements"] = schema.MapAttribute{
		MarkdownDescription: "What the section holds of each rule, by its `tf_name`: its position, its id and the rule as the " +
			"server stores it. Computed from `rules`, which is write-only, so that a plan shows one small change per edited rule.",
		ElementType: placementTypes(ctx).Placement,
		Computed:    true,
	}
	s.Attributes["unlisted"] = schema.MapAttribute{
		MarkdownDescription: "Id to description of rules in the section that `rules` does not list, for example made in the UI. " +
			"The next apply deletes them.",
		ElementType: types.StringType,
		Computed:    true,
	}
	return s
}
