// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package usergroup

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"

	dsgen "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/datasource_user_group"
	gen "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/resource_user_group"
)

// StateFromAPI folds a response into current — whatever Terraform already holds
// for this resource, which is the plan on create and update and the prior state
// on read. An attribute the response does not carry survives by not being
// assigned; one the API owns must be assigned unconditionally, or drift goes
// unnoticed.
//
// user_ids defaults to an empty set, so an empty group always reads back as one.
func StateFromAPI(ctx context.Context, api Response, current gen.UserGroupModel, diags *diag.Diagnostics) gen.UserGroupModel {
	m := current

	members := api.UserIds
	if members == nil {
		members = []string{} // a nil slice reflects to null, not to an empty set
	}
	ids, d := types.SetValueFrom(ctx, types.StringType, members)
	diags.Append(d...)

	m.Id = types.StringValue(api.Id)
	m.Name = types.StringValue(api.Name)
	m.UserIds = ids

	return m
}

// DataSourceStateFromAPI builds the data source's state. Separate from the
// resource's because the generated model is a different type, and there is
// nothing to fold into. Members are not part of the data source.
func DataSourceStateFromAPI(api Response) dsgen.UserGroupModel {
	return dsgen.UserGroupModel{
		Id:          types.StringValue(api.Id),
		Name:        types.StringValue(api.Name),
		CreatedAt:   types.StringValue(api.CreatedAt),
		LastUpdated: types.StringValue(api.LastUpdated),
	}
}
