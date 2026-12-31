// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

// Package user implements prismabrowser_user, a singular data source with no matching resource: users come from identity providers and are not created through the API.
package user

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework-validators/datasourcevalidator"
	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/PaloAltoNetworks/terraform-provider-prismabrowser/internal/core"
	dsgen "github.com/PaloAltoNetworks/terraform-provider-prismabrowser/internal/generated/datasource_user"
	"github.com/PaloAltoNetworks/terraform-provider-prismabrowser/internal/provider/client"
)

const Label = "User"

var (
	_ datasource.DataSource                     = (*DataSource)(nil)
	_ datasource.DataSourceWithConfigure        = (*DataSource)(nil)
	_ datasource.DataSourceWithConfigValidators = (*DataSource)(nil)
)

func NewDataSource() datasource.DataSource { return &DataSource{} }

type DataSource struct {
	client API
}

func (d *DataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_user"
}

// The generated schema makes id the only input, so email becomes a second lookup key. device_ids and user_groups become sets because the API promises no order.
func (d *DataSource) Schema(ctx context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	s := dsgen.UserDataSourceSchema(ctx)
	s.Attributes["id"] = schema.StringAttribute{
		Optional:            true,
		Computed:            true,
		Description:         "User ID. Set exactly one of id and email.",
		MarkdownDescription: "User ID. Set exactly one of `id` and `email`.",
	}
	s.Attributes["email"] = schema.StringAttribute{
		Optional:            true,
		Computed:            true,
		Description:         "Email of the user. Set exactly one of id and email. The email must match exactly, including case, and belong to one user only: users from different identity providers can share an email. Deleted users are not found by email.",
		MarkdownDescription: "Email of the user. Set exactly one of `id` and `email`. The email must match exactly, including case, and belong to one user only: users from different identity providers can share an email. Deleted users are not found by email.",
	}
	s.Attributes["device_ids"] = schema.SetAttribute{
		ElementType:         types.StringType,
		Computed:            true,
		Description:         "IDs of the user's devices",
		MarkdownDescription: "IDs of the user's devices",
	}
	s.Attributes["user_groups"] = schema.SetNestedAttribute{
		NestedObject: schema.NestedAttributeObject{
			Attributes: map[string]schema.Attribute{
				"id": schema.StringAttribute{
					Computed:            true,
					Description:         "ID of the user group",
					MarkdownDescription: "ID of the user group",
				},
				"name": schema.StringAttribute{
					Computed:            true,
					Description:         "Name of the user group",
					MarkdownDescription: "Name of the user group",
				},
			},
		},
		Computed:            true,
		Description:         "The user groups the user belongs to",
		MarkdownDescription: "The user groups the user belongs to",
	}
	resp.Schema = s
}

func (d *DataSource) ConfigValidators(context.Context) []datasource.ConfigValidator {
	return []datasource.ConfigValidator{
		datasourcevalidator.ExactlyOneOf(path.MatchRoot("id"), path.MatchRoot("email")),
	}
}

func (d *DataSource) Configure(_ context.Context, req datasource.ConfigureRequest, resp *datasource.ConfigureResponse) {
	c, ok := core.HTTPClient[*client.Client](req.ProviderData, &resp.Diagnostics)
	if !ok {
		return
	}
	d.client = API{http: c}
}

func (d *DataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	var config DataSourceModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &config)...)
	if resp.Diagnostics.HasError() {
		return
	}

	id := config.Id.ValueString()
	if !config.Email.IsNull() {
		id = d.idByEmail(ctx, config.Email.ValueString(), &resp.Diagnostics)
		if resp.Diagnostics.HasError() {
			return
		}
	}

	api, err := d.client.Read(ctx, id)
	// A missing user is an error, not an empty result, because the configuration depends on it.
	if errors.Is(err, client.ErrNotFound) {
		resp.Diagnostics.AddError(Label+" not found", fmt.Sprintf("no %s with id %q", Label, id))
		return
	}
	if err != nil {
		core.Failed(&resp.Diagnostics, "reading", Label, id, err)
		return
	}

	state := DataSourceStateFromAPI(ctx, api, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

// idByEmail resolves an email to the one user that has it. No match and several matches are both errors, because the configuration depends on exactly one user.
func (d *DataSource) idByEmail(ctx context.Context, email string, diags *diag.Diagnostics) string {
	users, err := d.client.UsersByEmail(ctx, email)
	if err != nil {
		core.Failed(diags, "listing", Label, "", err)
		return ""
	}
	switch len(users) {
	case 0:
		diags.AddError(Label+" not found", fmt.Sprintf("no %s with email %q", Label, email))
	case 1:
		return users[0].Id
	default:
		// The provider is what tells these users apart, e.g. "0UR01 (scm), 0UR02 (cie)".
		matches := make([]string, len(users))
		for i, u := range users {
			matches[i] = fmt.Sprintf("%s (%s)", u.Id, u.Provider)
		}
		diags.AddError("Several "+Label+"s match", fmt.Sprintf("%d %ss have the email %q: %s. Set id instead of email to pick one.", len(users), Label, email, strings.Join(matches, ", ")))
	}
	return ""
}
