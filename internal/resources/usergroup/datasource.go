// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package usergroup

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	dsschema "github.com/hashicorp/terraform-plugin-framework/datasource/schema"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/client"
	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/core"
	dsgen "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/datasource_user_group"
)

// This data source lives with the resource because it reads the same endpoint.
// A listing reads a different one and gets its own package under
// internal/datasources.

// NewDataSource reads one User Group by id.
func NewDataSource() datasource.DataSource {
	return core.NewItemDataSource[dsgen.UserGroupModel](itemDefinition{})()
}

type itemDefinition struct{}

var _ core.ItemDefinition[dsgen.UserGroupModel, Response] = itemDefinition{}

func (itemDefinition) Meta() core.Meta {
	return core.Meta{Name: "user_group", Label: "User Group"}
}

// No overrides: a data source has no plan, so the Optional+Computed problem the
// resource schema corrects does not arise.
func (itemDefinition) Schema(ctx context.Context) dsschema.Schema {
	return dsgen.UserGroupDataSourceSchema(ctx)
}

func (itemDefinition) API(c *client.Client) core.Reader[Response] {
	return API{http: c}
}

func (itemDefinition) ID(m dsgen.UserGroupModel) string {
	return m.Id.ValueString()
}

// StateFromAPI is in state.go, alongside the resource's.
