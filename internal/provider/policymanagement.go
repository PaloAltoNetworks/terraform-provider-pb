// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"fmt"

	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/provider/schema"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-framework/types/basetypes"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/provider/shared"
)

// policyManagementModel is the `policy_management` block: how each policy type is managed.
type policyManagementModel struct {
	AccessAndData types.String `tfsdk:"access_and_data"`
	SignIn        types.String `tfsdk:"sign_in"`
	Security      types.String `tfsdk:"security"`
	Customization types.String `tfsdk:"customization"`
}

// policyTypes pairs each attribute of the block with the policy type it sets.
func (m policyManagementModel) policyTypes() []struct {
	policyType string
	value      types.String
} {
	return []struct {
		policyType string
		value      types.String
	}{
		{shared.PolicyAccessAndData, m.AccessAndData},
		{shared.PolicySignIn, m.SignIn},
		{shared.PolicySecurity, m.Security},
		{shared.PolicyCustomization, m.Customization},
	}
}

// containerPolicyTypes are the policy types that have policy and section container resources, so the only ones `policy_management` changes anything for.
var containerPolicyTypes = map[string]bool{shared.PolicyAccessAndData: true}

func policyManagementAttribute() schema.SingleNestedAttribute {
	typeAttribute := func(display, resource, note string) schema.StringAttribute {
		return schema.StringAttribute{
			MarkdownDescription: fmt.Sprintf("How %s is managed. `%s` (the default): one `pb_%s_policy` resource owns the whole policy, and a `pb_%s_section` resource is an error. "+
				"`%s`: `pb_%s_section` resources each own one section and its rules, and a `pb_%s_policy` resource is an error; top-level rules and sections no resource manages are left alone.%s",
				display, shared.ManagePolicy, resource, resource, shared.ManageSections, resource, resource, note),
			Optional:   true,
			Validators: []validator.String{stringvalidator.OneOf(shared.ManagePolicy, shared.ManageSections)},
		}
	}
	return schema.SingleNestedAttribute{
		MarkdownDescription: "How much of each policy this configuration manages, per policy type. Every attribute defaults to `policy`. " +
			"Only `access_and_data` has an effect today; the others are accepted so the block does not change shape when their resources arrive.",
		Optional: true,
		Attributes: map[string]schema.Attribute{
			"access_and_data": typeAttribute("the access and data policy", "access_and_data",
				" `pb_access_and_data_policy` is not available yet, so `sections` is how the rules of this policy are managed for now."),
			"sign_in":       typeAttribute("the sign-in policy", "sign_in", ""),
			"security":      typeAttribute("the security policy", "security", ""),
			"customization": typeAttribute("the customization policy", "customization", ""),
		},
	}
}

// policyManagementModes reads the block into the mode of each policy type that sets one. A value that is unknown at configure time cannot be used: resources plan with the setting, before the values that would produce it exist.
func policyManagementModes(ctx context.Context, block types.Object) (map[string]string, diag.Diagnostics) {
	var diags diag.Diagnostics
	modes := map[string]string{}
	if block.IsNull() {
		return modes, diags
	}
	if block.IsUnknown() {
		diags.AddAttributeError(path.Root("policy_management"), "Unknown policy_management",
			"The provider needs policy_management to plan its resources. Set a value that is known before apply.")
		return modes, diags
	}
	var model policyManagementModel
	diags.Append(block.As(ctx, &model, basetypes.ObjectAsOptions{})...)
	if diags.HasError() {
		return modes, diags
	}
	for _, entry := range model.policyTypes() {
		key := shared.PolicyKey(entry.policyType)
		switch {
		case entry.value.IsUnknown():
			diags.AddAttributeError(path.Root("policy_management").AtName(key), "Unknown policy_management."+key,
				"The provider needs policy_management to plan its resources. Set a value that is known before apply.")
		case !entry.value.IsNull():
			modes[entry.policyType] = entry.value.ValueString()
		}
	}
	return modes, diags
}

// policyManagementWarnings warns about a setting that changes nothing yet, so that a setting that does nothing is not silent.
func policyManagementWarnings(modes map[string]string) diag.Diagnostics {
	var diags diag.Diagnostics
	for _, policyType := range []string{shared.PolicySignIn, shared.PolicySecurity, shared.PolicyCustomization, shared.PolicyAccessAndData} {
		mode, ok := modes[policyType]
		if !ok || mode == shared.ManagePolicy || containerPolicyTypes[policyType] {
			continue
		}
		key := shared.PolicyKey(policyType)
		diags.AddAttributeWarning(path.Root("policy_management").AtName(key), "policy_management has no effect for this policy type yet",
			fmt.Sprintf("policy_management.%s is %q, but there are no pb_%s_policy or pb_%s_section resources yet, so the setting changes nothing.", key, mode, key, key))
	}
	return diags
}
