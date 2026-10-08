// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package securityrule

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"

	dsgen "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/datasource_security_rule"
	gen "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/resource_security_rule"
)

// StateFromAPI folds a response into current — whatever Terraform already holds
// for this resource, which is the plan on create and update and the prior state
// on read. An attribute the response does not carry survives by not being
// assigned; one the API owns must be assigned unconditionally, or drift goes
// unnoticed.
//
// TODO:
//
//	m.Name = types.StringValue(api.Name)
//	m.Description = core.StringOrNull(api.Description)  // "" reads back as null
func StateFromAPI(ctx context.Context, api Response, current gen.SecurityRuleModel, diags *diag.Diagnostics) gen.SecurityRuleModel {
	m := current

	m.Id = types.StringValue(api.Id)

	return m
}

// DataSourceStateFromAPI builds the data source's state. Separate from the
// resource's because the generated model is a different type, and there is
// nothing to fold into.
//
// TODO: mirror the resource's StateFromAPI in this package's types.
func DataSourceStateFromAPI(ctx context.Context, api Response, diags *diag.Diagnostics) dsgen.SecurityRuleModel {
	return dsgen.SecurityRuleModel{
		Id: types.StringValue(api.Id),
	}
}
