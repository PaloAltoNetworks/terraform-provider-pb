// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package policypositions

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework-validators/listvalidator"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
)

// Hand-written, and the only one in the repo that is. CONTRIBUTING's rule is
// about not editing generator output; there is none here, because positions is
// not a spec entity with CRUD and pbgen will not scaffold it.

// PolicyTypes are the policies that have a positions endpoint.
var PolicyTypes = []string{"sign-in", "security", "access-and-data", "customization"}

func Schema(_ context.Context) schema.Schema {
	return schema.Schema{
		MarkdownDescription: "Pins the relative order of a declared subset of a policy's rules and " +
			"sections. A policy is an ordered list where position 1 is evaluated first. Only the ids " +
			"listed in `positions` are managed: rules the configuration does not mention are left where " +
			"they are and are never reported as drift, so a policy can be adopted incrementally. Set a " +
			"rule's `section_id` to move it into that section, or omit it to move the rule back to top " +
			"level: membership and order are applied together in one atomic request. Destroying the resource stops Terraform managing the order; it does not change " +
			"the live policy.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				MarkdownDescription: "The resource identifier, equal to `policy_type`.",
				Computed:            true,
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
			},

			// Changing the policy is a different resource, not an edit.
			"policy_type": schema.StringAttribute{
				MarkdownDescription: "The policy whose ordering is managed. One of `sign-in`, " +
					"`security`, `access-and-data`, `customization`.",
				Required: true,
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.RequiresReplace(),
				},
				Validators: []validator.String{
					stringvalidator.OneOf(PolicyTypes...),
				},
			},

			"positions": schema.ListNestedAttribute{
				MarkdownDescription: "The rules and sections whose relative order is managed, in the " +
					"order they should appear. Index 0 is evaluated first among them. Every id must " +
					"already exist in the live policy — this resource orders rules, it does not create " +
					"them. A section's rules must be listed as one unbroken block immediately after the " +
					"section itself.",
				Required: true,
				Validators: []validator.List{
					listvalidator.SizeAtLeast(1),
				},
				NestedObject: schema.NestedAttributeObject{
					Attributes: map[string]schema.Attribute{
						"type": schema.StringAttribute{
							MarkdownDescription: "`Rule` or `Section`.",
							Required:            true,
							Validators: []validator.String{
								stringvalidator.OneOf(TypeRule, TypeSection),
							},
						},
						"id": schema.StringAttribute{
							MarkdownDescription: "The rule or section id.",
							Required:            true,
						},
						// Not Computed: null has to keep meaning "top level".
						"section_id": schema.StringAttribute{
							MarkdownDescription: "The section this rule should belong to. Omit for a " +
								"top-level rule, and for a section. Changing it moves the rule.",
							Optional: true,
						},
					},
				},
			},
		},
	}
}
