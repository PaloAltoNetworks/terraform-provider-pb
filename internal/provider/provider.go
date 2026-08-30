// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"errors"
	"fmt"

	"github.com/hashicorp/terraform-plugin-framework/action"
	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/ephemeral"
	"github.com/hashicorp/terraform-plugin-framework/function"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/provider"
	"github.com/hashicorp/terraform-plugin-framework/provider/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-log/tflog"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/client"
)

// Ensure PBProvider satisfies various provider interfaces.
var _ provider.Provider = &PBProvider{}
var _ provider.ProviderWithFunctions = &PBProvider{}
var _ provider.ProviderWithEphemeralResources = &PBProvider{}
var _ provider.ProviderWithActions = &PBProvider{}

// PBProvider defines the provider implementation.
type PBProvider struct {
	// version is set to the provider version on release, "dev" when the
	// provider is built and ran locally, and "test" when running acceptance
	// testing.
	version string
}

// PBProviderModel describes the provider data model.
type PBProviderModel struct {
	ClientID                  types.String `tfsdk:"client_id"`
	ClientSecret              types.String `tfsdk:"client_secret"`
	TSGID                     types.String `tfsdk:"tsg_id"`
	Endpoint                  types.String `tfsdk:"endpoint"`
	AuthURL                   types.String `tfsdk:"auth_url"`
	SkipCredentialsValidation types.Bool   `tfsdk:"skip_credentials_validation"`
}

func (p *PBProvider) Metadata(ctx context.Context, req provider.MetadataRequest, resp *provider.MetadataResponse) {
	resp.TypeName = "pb"
	resp.Version = p.version
}

func (p *PBProvider) Schema(ctx context.Context, req provider.SchemaRequest, resp *provider.SchemaResponse) {
	resp.Schema = schema.Schema{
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
				MarkdownDescription: "Tenant Service Group ID, sent as OAuth scope `tsg_id:<id>`. May also be set via the `PB_TSG_ID` environment variable.",
				Optional:            true,
			},
			"endpoint": schema.StringAttribute{
				MarkdownDescription: "PB API endpoint URL. May also be set via the `PB_ENDPOINT` environment variable. Defaults to production.",
				Optional:            true,
			},
			"auth_url": schema.StringAttribute{
				MarkdownDescription: "OAuth2 token endpoint URL. May also be set via the `PB_AUTH_URL` environment variable. Defaults to production.",
				Optional:            true,
			},
			"skip_credentials_validation": schema.BoolAttribute{
				MarkdownDescription: "Skip the identity validation normally performed during provider configuration. Useful for testing or air-gapped environments.",
				Optional:            true,
			},
		},
	}
}

func (p *PBProvider) Configure(ctx context.Context, req provider.ConfigureRequest, resp *provider.ConfigureResponse) {
	var data PBProviderModel

	resp.Diagnostics.Append(req.Config.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}

	// Guard against unknown values (e.g., values wired to other resource outputs).
	// An unknown credential is treated as empty during config time, which silently
	// mis-authenticates or triggers "missing credentials" — wrong error message.
	if data.ClientID.IsUnknown() {
		resp.Diagnostics.AddAttributeError(
			path.Root("client_id"),
			"Unknown Client ID",
			"The provider cannot authenticate because client_id depends on a value known only after apply. "+
				"Set a static value, or use the PB_CLIENT_ID environment variable.",
		)
	}
	if data.ClientSecret.IsUnknown() {
		resp.Diagnostics.AddAttributeError(
			path.Root("client_secret"),
			"Unknown Client Secret",
			"The provider cannot authenticate because client_secret depends on a value known only after apply. "+
				"Set a static value, or use the PB_CLIENT_SECRET environment variable.",
		)
	}
	if data.Endpoint.IsUnknown() {
		resp.Diagnostics.AddAttributeWarning(
			path.Root("endpoint"),
			"Unknown Endpoint",
			"The endpoint depends on a value known only after apply. Defaults will be used during planning. "+
				"Set a static value or use the PB_ENDPOINT environment variable to avoid this.",
		)
	}
	if data.AuthURL.IsUnknown() {
		resp.Diagnostics.AddAttributeWarning(
			path.Root("auth_url"),
			"Unknown Auth URL",
			"The auth_url depends on a value known only after apply. Defaults will be used during planning. "+
				"Set a static value or use the PB_AUTH_URL environment variable to avoid this.",
		)
	}
	if resp.Diagnostics.HasError() {
		return
	}

	// Resolve credentials: config > environment > defaults.
	creds, err := ResolveCredentials(
		ctx,
		data.ClientID.ValueString(),
		data.ClientSecret.ValueString(),
		data.TSGID.ValueString(),
		data.Endpoint.ValueString(),
		data.AuthURL.ValueString(),
	)
	if err != nil {
		var chainErr *ChainError
		if errors.As(err, &chainErr) {
			resp.Diagnostics.AddError(
				"No Valid Credential Sources Found",
				fmt.Sprintf(
					"No PB credentials were found.\n\n%s\n"+
						"Provide credentials via one of:\n"+
						"  - Set client_id and client_secret in the provider block\n"+
						"  - Export PB_CLIENT_ID and PB_CLIENT_SECRET\n"+
						"See https://docs.paloaltonetworks.com/sase/sase-getting-started/get-started-with-prisma-browser for details.",
					err,
				),
			)
		} else {
			resp.Diagnostics.AddError("Failed to Resolve Credentials", err.Error())
		}
		return
	}

	// Apply defaults for endpoint and auth_url (production by default).
	if creds.Endpoint == "" {
		creds.Endpoint = "https://api.sase.paloaltonetworks.com/seb-api"
	}
	if creds.AuthURL == "" {
		creds.AuthURL = "https://auth.apps.paloaltonetworks.com/auth/v1/oauth2/access_token"
	}

	tflog.Debug(ctx, "resolved credentials", map[string]any{"source": creds.Source})

	// Mint an OAuth token for this provider's lifetime.
	token, err := client.FetchToken(ctx, creds.AuthURL, creds.ClientID, creds.ClientSecret, creds.TSGID)
	if err != nil {
		resp.Diagnostics.AddError("Failed to Authenticate", err.Error())
		return
	}

	// TODO: optional credentials validation (skip_credentials_validation gate) — call an identity
	// endpoint here if not set.
	_ = data.SkipCredentialsValidation

	// Build the HTTP client and wire it to resources and data sources.
	pbClient := client.New(creds.Endpoint, token)
	resp.DataSourceData = pbClient
	resp.ResourceData = pbClient
}

func (p *PBProvider) Resources(ctx context.Context) []func() resource.Resource {
	return []func() resource.Resource{
		NewUserGroupResource,
		NewSecurityRuleResource,
		NewSignInRuleResource,
		NewCustomizationRuleResource,
		NewAccessAndDataRuleResource,
		NewDeviceGroupResource,
		NewSecuritySectionResource,
		NewSignInSectionResource,
		NewCustomizationSectionResource,
		NewAccessAndDataSectionResource,
	}
}

func (p *PBProvider) EphemeralResources(ctx context.Context) []func() ephemeral.EphemeralResource {
	return nil
}

func (p *PBProvider) DataSources(ctx context.Context) []func() datasource.DataSource {
	return []func() datasource.DataSource{
		NewDeviceGroupDataSource,
		NewUserGroupDataSource,
		NewUserGroupsDataSource,
		NewDeviceGroupsDataSource,
		NewSecurityRulesDataSource,
		NewSignInRuleDataSource,
		NewSecurityRuleDataSource,
		NewCustomizationRuleDataSource,
		NewSignInRulesDataSource,
		NewCustomizationRulesDataSource,
		NewAccessAndDataRuleDataSource,
		NewAccessAndDataRulesDataSource,
	}
}

func (p *PBProvider) Functions(ctx context.Context) []func() function.Function {
	return nil
}

func (p *PBProvider) Actions(ctx context.Context) []func() action.Action {
	return nil
}

func New(version string) func() provider.Provider {
	return func() provider.Provider {
		return &PBProvider{
			version: version,
		}
	}
}
