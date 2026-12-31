// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"github.com/hashicorp/terraform-plugin-framework/action"
	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/resource"

	"github.com/PaloAltoNetworks/terraform-provider-prisma-browser/internal/provider/actions/publishdraft"

	// pbgen:begin imports
	"github.com/PaloAltoNetworks/terraform-provider-prisma-browser/internal/provider/datasources/signinrules"
	"github.com/PaloAltoNetworks/terraform-provider-prisma-browser/internal/provider/datasources/user"
	"github.com/PaloAltoNetworks/terraform-provider-prisma-browser/internal/provider/resources/accessanddatarule"
	"github.com/PaloAltoNetworks/terraform-provider-prisma-browser/internal/provider/resources/accessanddatasection"
	"github.com/PaloAltoNetworks/terraform-provider-prisma-browser/internal/provider/resources/customapplication"
	"github.com/PaloAltoNetworks/terraform-provider-prisma-browser/internal/provider/resources/customizationrule"
	"github.com/PaloAltoNetworks/terraform-provider-prisma-browser/internal/provider/resources/customizationsection"
	"github.com/PaloAltoNetworks/terraform-provider-prisma-browser/internal/provider/resources/devicegroup"
	"github.com/PaloAltoNetworks/terraform-provider-prisma-browser/internal/provider/resources/policypositions"
	"github.com/PaloAltoNetworks/terraform-provider-prisma-browser/internal/provider/resources/securityrule"
	"github.com/PaloAltoNetworks/terraform-provider-prisma-browser/internal/provider/resources/securitysection"
	"github.com/PaloAltoNetworks/terraform-provider-prisma-browser/internal/provider/resources/signinrule"
	"github.com/PaloAltoNetworks/terraform-provider-prisma-browser/internal/provider/resources/signinsection"
	"github.com/PaloAltoNetworks/terraform-provider-prisma-browser/internal/provider/resources/usergroup"
	// pbgen:end imports
)

// The registry: one entry per package.
//
// The marked regions are maintained by pbgen, which inserts each scaffolded
// constructor in order. Editing them by hand is fine — pbgen sorts whatever it
// finds — but adding a package here is not a step anyone has to remember.
//
// `go run ./cmd/pbgen list` shows what is still to be migrated onto
// internal/core; sign_in_rule is the reference implementation.

var resources = []func() resource.Resource{
	// pbgen:begin resources
	accessanddatarule.NewResource,
	accessanddatasection.NewResource,
	customapplication.NewResource,
	customizationrule.NewResource,
	customizationsection.NewResource,
	devicegroup.NewResource,
	policypositions.NewResource,
	securityrule.NewResource,
	securitysection.NewResource,
	signinrule.NewResource,
	signinsection.NewResource,
	usergroup.NewResource,
	// pbgen:end resources
}

var dataSources = []func() datasource.DataSource{
	// pbgen:begin dataSources
	accessanddatarule.NewDataSource,
	customizationrule.NewDataSource,
	devicegroup.NewDataSource,
	securityrule.NewDataSource,
	signinrule.NewDataSource,
	signinrules.NewDataSource,
	user.NewDataSource,
	usergroup.NewDataSource,
	// pbgen:end dataSources
}

var actions = []func() action.Action{
	publishdraft.NewAction,
}
