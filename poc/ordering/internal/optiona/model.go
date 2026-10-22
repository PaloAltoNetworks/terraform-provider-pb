// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package optiona

import (
	"github.com/hashicorp/terraform-plugin-framework/types"

	"example.com/terraform-provider-orderpoc/internal/mockapi"
)

type policyModel struct {
	ID   types.String `tfsdk:"id"`
	Name types.String `tfsdk:"name"`
	Item []itemModel  `tfsdk:"item"`
}

// Exactly one of Rule or Section is set; a missing block reads as nil.
type itemModel struct {
	Rule    *ruleModel    `tfsdk:"rule"`
	Section *sectionModel `tfsdk:"section"`
}

type ruleModel struct {
	ID          types.String `tfsdk:"id"`
	Name        types.String `tfsdk:"name"`
	Description types.String `tfsdk:"description"`
	Enabled     types.Bool   `tfsdk:"enabled"`
	Action      types.String `tfsdk:"action"`
}

type sectionModel struct {
	ID          types.String `tfsdk:"id"`
	Name        types.String `tfsdk:"name"`
	Description types.String `tfsdk:"description"`
	Rule        []ruleModel  `tfsdk:"rule"`
}

// Blocks are never null in Terraform: an absent block list is empty. Every
// slice handed to the framework is therefore non-nil.

func modelFromPolicy(p mockapi.Policy) policyModel {
	m := policyModel{ID: types.StringValue(p.Name), Name: types.StringValue(p.Name), Item: []itemModel{}}
	for _, it := range p.Items {
		if it.Section != nil {
			s := &sectionModel{
				ID:          types.StringValue(it.Section.ID),
				Name:        types.StringValue(it.Section.Name),
				Description: optionalString(it.Section.Description),
				Rule:        []ruleModel{},
			}
			for _, r := range it.Section.Rules {
				s.Rule = append(s.Rule, ruleFromAPI(r))
			}
			m.Item = append(m.Item, itemModel{Section: s})
			continue
		}
		r := ruleFromAPI(*it.Rule)
		m.Item = append(m.Item, itemModel{Rule: &r})
	}
	return m
}

func ruleFromAPI(r mockapi.Rule) ruleModel {
	return ruleModel{
		ID:          types.StringValue(r.ID),
		Name:        types.StringValue(r.Name),
		Description: optionalString(r.Description),
		Enabled:     types.BoolValue(r.Enabled),
		Action:      types.StringValue(r.Action),
	}
}

func typesString(s string) types.String { return types.StringValue(s) }

// The API has no null, only "". An unset description stays null in state so a
// configuration that omits it shows no diff.
func optionalString(s string) types.String {
	if s == "" {
		return types.StringNull()
	}
	return types.StringValue(s)
}

func (r ruleModel) input() mockapi.RuleInput {
	return mockapi.RuleInput{
		Name:        r.Name.ValueString(),
		Description: r.Description.ValueString(),
		Enabled:     r.Enabled.IsNull() || r.Enabled.IsUnknown() || r.Enabled.ValueBool(),
		Action:      r.Action.ValueString(),
	}
}

func (s sectionModel) input() mockapi.SectionInput {
	return mockapi.SectionInput{Name: s.Name.ValueString(), Description: s.Description.ValueString()}
}

// knownID is the id a planned item already has, or "" for one to create.
func knownID(v types.String) string {
	if v.IsNull() || v.IsUnknown() {
		return ""
	}
	return v.ValueString()
}

// ids lists every rule and section id in a model, for private state.
func (m policyModel) ids() []string {
	var out []string
	for _, it := range m.Item {
		if it.Rule != nil {
			out = append(out, knownID(it.Rule.ID))
			continue
		}
		out = append(out, knownID(it.Section.ID))
		for _, r := range it.Section.Rule {
			out = append(out, knownID(r.ID))
		}
	}
	return out
}
