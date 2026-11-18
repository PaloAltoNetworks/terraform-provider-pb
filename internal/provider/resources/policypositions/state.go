// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package policypositions

import "github.com/hashicorp/terraform-plugin-framework/types"

// StateFromAPI builds items from the live top level. An item current already
// holds keeps its name, which is a label; one current does not hold is
// out-of-band and goes last, so the plan shows it as one removal rather than
// as every later index changing.
func StateFromAPI(live []PolicyItem, current Model) Model {
	names := map[string]types.String{}
	for _, it := range current.Items {
		names[it.Id.ValueString()] = it.Name
	}

	items := []ItemModel{}
	outOfBand := []ItemModel{}
	for _, l := range live {
		if l.IsBaseline || l.Section != nil {
			continue
		}

		item := ItemModel{
			Type: types.StringValue("rule"),
			Id:   types.StringValue(l.Id),
			Name: types.StringValue(l.Name),
		}
		if l.Type == TypeSection {
			item.Type = types.StringValue("section")
		}

		name, known := names[l.Id]
		if !known {
			outOfBand = append(outOfBand, item)
			continue
		}
		item.Name = name
		items = append(items, item)
	}

	return Model{
		Id:         current.PolicyType,
		PolicyType: current.PolicyType,
		Items:      append(items, outOfBand...),
	}
}
