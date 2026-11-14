// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package customizationsection

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

// id and name are assigned unconditionally: preferring the value Terraform
// already holds would hide a rename made in the dashboard. A rule current
// already lists keeps its name, which is a label; one it does not list is
// out-of-band and goes last, so the plan shows it as one removal rather than
// as every later index changing.
func StateFromAPI(_ context.Context, api Response, live []PolicyItem, current Model, _ *diag.Diagnostics) Model {
	names := map[string]types.String{}
	for _, it := range current.Items {
		names[it.Id.ValueString()] = it.Name
	}

	items := []ItemModel{}
	outOfBand := []ItemModel{}
	for _, l := range live {
		name, known := names[l.Id]
		if !known {
			outOfBand = append(outOfBand, ItemModel{Id: types.StringValue(l.Id), Name: types.StringValue(l.Name)})
			continue
		}
		items = append(items, ItemModel{Id: types.StringValue(l.Id), Name: name})
	}

	return Model{
		Id:    types.StringValue(api.Id),
		Name:  types.StringValue(api.Name),
		Items: append(items, outOfBand...),
	}
}
