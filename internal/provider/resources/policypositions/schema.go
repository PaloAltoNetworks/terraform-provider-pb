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
		},

		Blocks: map[string]schema.Block{
			// rule is a set, section is a list, and the difference matters in a
			// plan. Ordering is `priority`, so block order carries no meaning;
			// a list of rules would be matched by index, and inserting one would
			// render as every later rule changing identity. A set matches by
			// content, so an inserted rule is an addition and nothing else moves.
			//
			// A section cannot be a set for the same reason: the hash covers its
			// nested rules, so adding or removing one makes it a different
			// element and the whole section renders as removed and re-added. A
			// list matches it by position and shows the nested change in place.
			// Sections are few and rarely reordered, so index matching costs
			// little here.
			//
			// A rule written inside a section belongs to it: membership is the
			// nesting, so there is no section_id to get wrong and no type to
			// state.
			"rule":    ruleBlock("A rule at the top level of the policy."),
			"section": sectionBlock(),
		},
	}
}

// Identical at both levels, so one definition serves the top level and the
// inside of a section.
func ruleBlock(description string) schema.SetNestedBlock {
	return schema.SetNestedBlock{
		MarkdownDescription: description + " The id must already exist in the live policy — this " +
			"resource orders rules, it does not create them.",
		NestedObject: schema.NestedBlockObject{
			Attributes: map[string]schema.Attribute{
				"priority": priorityAttribute(),
				"id": schema.StringAttribute{
					MarkdownDescription: "The rule id.",
					Required:            true,
				},
				"description": schema.StringAttribute{
					MarkdownDescription: "A label for this rule, shown in the plan so a moved rule can be told apart " +
						"by more than its id. Client-side only: it is never sent to the API.",
					Optional: true,
				},
			},
		},
	}
}

func sectionBlock() schema.ListNestedBlock {
	return schema.ListNestedBlock{
		MarkdownDescription: "A section whose position is managed, and the rules inside it.",
		NestedObject: schema.NestedBlockObject{
			Attributes: map[string]schema.Attribute{
				"priority": priorityAttribute(),
				"id": schema.StringAttribute{
					MarkdownDescription: "The section id.",
					Required:            true,
				},
				"description": schema.StringAttribute{
					MarkdownDescription: "A label for this section, shown in the plan so a moved section can be told " +
						"apart by more than its id. Client-side only: it is never sent to the API.",
					Optional: true,
				},
			},
			Blocks: map[string]schema.Block{
				"rule": ruleBlock("A rule inside this section."),
			},
		},
	}
}

// One number across every block, rule and section alike.
func priorityAttribute() schema.Int64Attribute {
	return schema.Int64Attribute{
		MarkdownDescription: "Where this item sits in the policy, lowest first. Counts across rules " +
			"and sections together, and must run `1`..`N` with no gaps and no duplicates — that is how " +
			"the API numbers positions, so any other scale is a value it cannot hold.",
		Required: true,
	}
}
