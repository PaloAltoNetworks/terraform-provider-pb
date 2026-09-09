// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package usergroup

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/client"
	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/core"
	gen "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/resource_user_group"
)

// NewResource is what the provider registry references.
func NewResource() resource.Resource {
	return core.NewResource[gen.UserGroupModel](definition{})()
}

// definition wires the pieces together and holds no logic: CRUD is in
// core/resource.go, conversion in body.go and state.go, transport in client.go.
type definition struct{}

var _ core.Definition[gen.UserGroupModel, Body, Response] = definition{}

func (definition) Meta() core.Meta {
	return core.Meta{Name: "user_group", Label: "User Group"}
}

func (definition) Schema(ctx context.Context) schema.Schema {
	return Schema(ctx)
}

func (definition) API(c *client.Client) core.API[Body, Response] {
	return API{http: c}
}

func (definition) ID(m gen.UserGroupModel) string {
	return m.Id.ValueString()
}

// BodyFromPlan is in body.go and StateFromAPI in state.go: each is declared once,
// as the method, in the file named after it.

// ImportIgnores lists attributes an import cannot recover — the ones the API
// accepts and never returns.
//
// TODO: list them with a reason each, or delete this method if there are none.
func (definition) ImportIgnores() []string {
	return nil
}
