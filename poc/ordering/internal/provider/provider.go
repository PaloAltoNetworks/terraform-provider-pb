// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

// Package provider is the orderpoc Terraform provider: option D's resources,
// talking to the mock API.
package provider

import (
	"context"
	"os"
	"time"

	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/provider"
	"github.com/hashicorp/terraform-plugin-framework/provider/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"example.com/terraform-provider-orderpoc/internal/mockapi"
	"example.com/terraform-provider-orderpoc/internal/optiond"
)

const (
	envDataFile = "ORDERPOC_DATA_FILE"
	envCallLog  = "ORDERPOC_CALL_LOG"

	// Relative to the directory Terraform runs in.
	defaultDataFile = "orderpoc.data.json"
)

type orderpocProvider struct{ version string }

var _ provider.ProviderWithValidateConfig = &orderpocProvider{}

func New(version string) func() provider.Provider {
	return func() provider.Provider { return &orderpocProvider{version: version} }
}

type providerModel struct {
	DataFile              types.String `tfsdk:"data_file"`
	CallLog               types.String `tfsdk:"call_log"`
	WriteDelayMs          types.Int64  `tfsdk:"write_delay_ms"`
	AllowConcurrentWrites types.Bool   `tfsdk:"allow_concurrent_writes"`
	PageSizeCap           types.Int64  `tfsdk:"page_size_cap"`
	Management            types.String `tfsdk:"management"`
}

func (p *orderpocProvider) Metadata(_ context.Context, _ provider.MetadataRequest, resp *provider.MetadataResponse) {
	resp.TypeName = "orderpoc"
	resp.Version = p.version
}

func (p *orderpocProvider) Schema(_ context.Context, _ provider.SchemaRequest, resp *provider.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Proof-of-concept provider comparing ways to order policy rules and sections, " +
			"backed by a mock API persisted to a local JSON file.",
		Attributes: map[string]schema.Attribute{
			"data_file": schema.StringAttribute{
				MarkdownDescription: "JSON file the mock API keeps every policy in. Falls back to `" + envDataFile +
					"`, then `" + defaultDataFile + "` in the working directory.",
				Optional: true,
			},
			"call_log": schema.StringAttribute{
				MarkdownDescription: "Optional JSON-lines file recording every mock API call. Falls back to `" + envCallLog + "`.",
				Optional:            true,
			},
			"write_delay_ms": schema.Int64Attribute{
				MarkdownDescription: "Simulated server time per write, in milliseconds. Makes concurrent-write " +
					"rejections observable, as they are on the real API.",
				Optional: true,
			},
			"allow_concurrent_writes": schema.BoolAttribute{
				MarkdownDescription: "The real API rejects a write while another write to the same policy is in " +
					"progress, and so does the mock by default. Set to `true` to lift that.",
				Optional: true,
			},
			"page_size_cap": schema.Int64Attribute{
				MarkdownDescription: "Most rows the mock returns per page of the policy listing, whatever the provider asks for. " +
					"Unset means the real API's maximum (1000). Set it low to make a small policy span several pages.",
				Optional: true,
			},
			"management": schema.StringAttribute{
				MarkdownDescription: "Option D only: how much of a policy this configuration manages. `policy` (the default): " +
					"an `orderpoc_policy_d` and every section and rule. `sections`: some `orderpoc_section_d` and their rules, " +
					"with no `orderpoc_policy_d`.",
				Optional:   true,
				Validators: []validator.String{stringvalidator.OneOf(optiond.ManagePolicy, optiond.ManageSections)},
			},
		},
	}
}

// ValidateConfig runs even when the configuration has no resources, unlike
// Configure, so a bad setting is caught on every plan.
func (p *orderpocProvider) ValidateConfig(ctx context.Context, req provider.ValidateConfigRequest, resp *provider.ValidateConfigResponse) {
	var cfg providerModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &cfg)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if !cfg.WriteDelayMs.IsNull() && !cfg.WriteDelayMs.IsUnknown() && cfg.WriteDelayMs.ValueInt64() < 0 {
		resp.Diagnostics.AddAttributeError(path.Root("write_delay_ms"), "Invalid write delay", "write_delay_ms cannot be negative.")
	}
	if !cfg.PageSizeCap.IsNull() && !cfg.PageSizeCap.IsUnknown() && cfg.PageSizeCap.ValueInt64() < 1 {
		resp.Diagnostics.AddAttributeError(path.Root("page_size_cap"), "Invalid page size cap", "page_size_cap must be at least 1.")
	}
}

func (p *orderpocProvider) Configure(ctx context.Context, req provider.ConfigureRequest, resp *provider.ConfigureResponse) {
	var cfg providerModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &cfg)...)
	if resp.Diagnostics.HasError() {
		return
	}

	for attr, unknown := range map[string]bool{
		"data_file":               cfg.DataFile.IsUnknown(),
		"call_log":                cfg.CallLog.IsUnknown(),
		"write_delay_ms":          cfg.WriteDelayMs.IsUnknown(),
		"allow_concurrent_writes": cfg.AllowConcurrentWrites.IsUnknown(),
		"page_size_cap":           cfg.PageSizeCap.IsUnknown(),
		"management":              cfg.Management.IsUnknown(),
	} {
		if unknown {
			resp.Diagnostics.AddAttributeError(path.Root(attr), "Unknown provider setting",
				"The orderpoc provider needs "+attr+" during plan; set it to a value known before apply.")
		}
	}
	if resp.Diagnostics.HasError() {
		return
	}

	opts := mockapi.Options{
		DataFile:              firstNonEmpty(cfg.DataFile.ValueString(), os.Getenv(envDataFile), defaultDataFile),
		CallLog:               firstNonEmpty(cfg.CallLog.ValueString(), os.Getenv(envCallLog)),
		WriteDelay:            time.Duration(cfg.WriteDelayMs.ValueInt64()) * time.Millisecond,
		AllowConcurrentWrites: cfg.AllowConcurrentWrites.ValueBool(),
		PageSizeCap:           int(cfg.PageSizeCap.ValueInt64()),
	}
	client, err := mockapi.New(opts)
	if err != nil {
		resp.Diagnostics.AddError("Invalid provider configuration", err.Error())
		return
	}
	optiond.SetManagement(client, cfg.Management.ValueString())
	resp.ResourceData = client
	resp.DataSourceData = client
}

func (p *orderpocProvider) Resources(context.Context) []func() resource.Resource {
	return []func() resource.Resource{
		optiond.NewSectionResource,
		optiond.NewPolicyResource,
	}
}

func (p *orderpocProvider) DataSources(context.Context) []func() datasource.DataSource {
	return nil
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}
