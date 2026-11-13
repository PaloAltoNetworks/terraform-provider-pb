// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package accessanddatasection

import "github.com/hashicorp/terraform-plugin-framework/types"

// Model is the resource's plan and state. Rules is write-only, so it is null in both: what the plan and
// the state hold of the rules is Placements, and Unlisted holds what is in the section that the
// configuration does not list.
type Model struct {
	Id         types.String `tfsdk:"id"`
	Name       types.String `tfsdk:"name"`
	Rules      types.List   `tfsdk:"rules"`
	Placements types.Map    `tfsdk:"placements"`
	Unlisted   types.Map    `tfsdk:"unlisted"`
}
