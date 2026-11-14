// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package policypositions

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
)

// Hand-written: positions is not a spec entity with CRUD, so there is nothing to generate from.

var PolicyTypes = []string{"sign-in", "security", "access-and-data", "customization"}

func Schema(_ context.Context) schema.Schema {
	return schema.Schema{
		MarkdownDescription: "Owns the order of the top level of a policy: its standalone rules and its " +
			"sections. `items` is the complete top level, in evaluation order. A rule or section that " +
			"exists in the policy but is not listed is deleted on apply. The order of the rules inside a " +
			"section is owned by that section's resource, and the policy's baseline rule is handled " +
			"internally. Destroying this resource stops Terraform managing the order; it does not change " +
			"the live policy.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				MarkdownDescription: "The resource identifier, equal to `policy_type`.",
				Computed:            true,
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
			},
			"policy_type": schema.StringAttribute{
				MarkdownDescription: "The policy whose order is managed. One of `sign-in`, `security`, " +
					"`access-and-data`, `customization`.",
				Required: true,
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.RequiresReplace(),
				},
				Validators: []validator.String{
					stringvalidator.OneOf(PolicyTypes...),
				},
			},
			"items": schema.ListNestedAttribute{
				MarkdownDescription: "Every standalone rule and section of the policy, first evaluated first.",
				Required:            true,
				NestedObject: schema.NestedAttributeObject{
					Attributes: map[string]schema.Attribute{
						"type": schema.StringAttribute{
							MarkdownDescription: "`rule` or `section`.",
							Required:            true,
							Validators: []validator.String{
								stringvalidator.OneOf("rule", "section"),
							},
						},
						"id": schema.StringAttribute{
							MarkdownDescription: "The id of the rule or section.",
							Required:            true,
						},
						"name": schema.StringAttribute{
							MarkdownDescription: "A label shown in the plan, so a moved item can be told apart by more " +
								"than its id. Never sent to the API. Reference the rule's or section's `name` to show " +
								"its real name.",
							Required: true,
						},
					},
				},
			},
		},
	}
}
