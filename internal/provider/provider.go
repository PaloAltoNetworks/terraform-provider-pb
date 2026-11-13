// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

// Package provider wires the Terraform provider: schema, authentication, and the
// registry of resources and data sources.
//
// It holds no resource logic. A resource lives in its own package under
// internal/provider/resources and is built on internal/core; this package only names it.
package provider

import (
	"context"
	"errors"
	"fmt"

	"github.com/hashicorp/terraform-plugin-framework/action"
	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/provider"
	"github.com/hashicorp/terraform-plugin-framework/provider/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-log/tflog"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/provider/client"
	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/provider/shared"
)

var (
	_ provider.Provider            = (*PBProvider)(nil)
	_ provider.ProviderWithActions = (*PBProvider)(nil)
)

// PBProvider is the provider implementation.
type PBProvider struct {
	// version is the provider version on release, "dev" for a local build and
	// "test" under acceptance testing.
	version string
}

// New returns the provider constructor the plugin server takes.
func New(version string) func() provider.Provider {
	return func() provider.Provider { return &PBProvider{version: version} }
}

// Model is the provider block.
type Model struct {
	ClientID                  types.String `tfsdk:"client_id"`
	ClientSecret              types.String `tfsdk:"client_secret"`
	TSGID                     types.String `tfsdk:"tsg_id"`
	Endpoint                  types.String `tfsdk:"endpoint"`
	AuthURL                   types.String `tfsdk:"auth_url"`
	SkipCredentialsValidation types.Bool   `tfsdk:"skip_credentials_validation"`
	PolicyManagement          types.Object `tfsdk:"policy_management"`
}

func (p *PBProvider) Metadata(_ context.Context, _ provider.MetadataRequest, resp *provider.MetadataResponse) {
	resp.TypeName = "pb"
	resp.Version = p.version
}

func (p *PBProvider) Schema(_ context.Context, _ provider.SchemaRequest, resp *provider.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Manage Prisma Browser configuration.",
		Attributes: map[string]schema.Attribute{
			"client_id": schema.StringAttribute{
				MarkdownDescription: "Service-account client ID. May also be set via the `PB_CLIENT_ID` environment variable.",
				Optional:            true,
			},
			"client_secret": schema.StringAttribute{
				MarkdownDescription: "Service-account client secret. May also be set via the `PB_CLIENT_SECRET` environment variable.",
				Optional:            true,
				Sensitive:           true,
			},
			"tsg_id": schema.StringAttribute{
				MarkdownDescription: "Tenant Service Group ID. May also be set via the `PB_TSG_ID` environment variable.",
				Optional:            true,
			},
			"endpoint": schema.StringAttribute{
				MarkdownDescription: "API endpoint. May also be set via the `PB_ENDPOINT` environment variable. Defaults to `" + DefaultEndpoint + "`.",
				Optional:            true,
			},
			"auth_url": schema.StringAttribute{
				MarkdownDescription: "OAuth2 token endpoint. May also be set via the `PB_AUTH_URL` environment variable. Defaults to `" + DefaultAuthURL + "`.",
				Optional:            true,
			},
			"skip_credentials_validation": schema.BoolAttribute{
				MarkdownDescription: "Skip verifying the credentials when the provider is configured.",
				Optional:            true,
			},
			"policy_management": policyManagementAttribute(),
		},
	}
}

func (p *PBProvider) Configure(ctx context.Context, req provider.ConfigureRequest, resp *provider.ConfigureResponse) {
	var data Model
	resp.Diagnostics.Append(req.Config.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}

	// A credential that is unknown at configure time cannot be used: the
	// provider is configured before the resources that would produce it.
	for _, unknown := range []struct {
		value types.String
		name  string
		env   string
	}{
		{data.ClientID, "client_id", "PB_CLIENT_ID"},
		{data.ClientSecret, "client_secret", "PB_CLIENT_SECRET"},
	} {
		if unknown.value.IsUnknown() {
			resp.Diagnostics.AddAttributeError(
				path.Root(unknown.name),
				"Unknown "+unknown.name,
				fmt.Sprintf("The provider cannot authenticate because %s depends on a value known "+
					"only after apply. Set a static value, or use the %s environment variable.",
					unknown.name, unknown.env),
			)
		}
	}
	if resp.Diagnostics.HasError() {
		return
	}

	modes, diags := policyManagementModes(ctx, data.PolicyManagement)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.Append(policyManagementWarnings(modes)...)

	creds, err := ResolveCredentials(ctx,
		data.ClientID.ValueString(),
		data.ClientSecret.ValueString(),
		data.TSGID.ValueString(),
		data.Endpoint.ValueString(),
		data.AuthURL.ValueString(),
	)
	if err != nil {
		var chain *ChainError
		if errors.As(err, &chain) {
			resp.Diagnostics.AddError(
				"No Valid Credential Sources Found",
				fmt.Sprintf("No Prisma Browser credentials were found.\n\n%s\n"+
					"Provide credentials via one of:\n"+
					"  - client_id and client_secret in the provider block\n"+
					"  - the PB_CLIENT_ID and PB_CLIENT_SECRET environment variables\n", err),
			)
		} else {
			resp.Diagnostics.AddError("Failed to Resolve Credentials", err.Error())
		}
		return
	}
	ApplyDefaults(creds)

	tflog.Debug(ctx, "resolved credentials", map[string]any{"source": creds.Source})

	token, err := client.FetchToken(ctx, creds.AuthURL, creds.ClientID, creds.ClientSecret, creds.TSGID)
	if err != nil {
		resp.Diagnostics.AddError("Failed to Authenticate", err.Error())
		return
	}

	// TODO: honour skip_credentials_validation by calling an identity endpoint
	// here when it is not set.
	_ = data.SkipCredentialsValidation

	c := client.New(creds.Endpoint, token)
	shared.SetPolicyManagement(c, modes)
	resp.ResourceData = c
	resp.DataSourceData = c
	resp.ActionData = c
}

func (p *PBProvider) Resources(_ context.Context) []func() resource.Resource {
	return resources
}

func (p *PBProvider) DataSources(_ context.Context) []func() datasource.DataSource {
	return dataSources
}

func (p *PBProvider) Actions(_ context.Context) []func() action.Action {
	return actions
}
