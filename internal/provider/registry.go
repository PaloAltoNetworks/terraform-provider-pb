// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/resource"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/datasources/signinrules"
	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/resources/signinrule"
)

// The registry. One entry per resource package; adding a resource means adding
// its constructors here and nowhere else.
//
// Only sign_in_rule is present on this branch: it is the reference
// implementation of the internal/core framework, and the remaining resources are
// being migrated onto it one at a time.

var resources = []func() resource.Resource{
	signinrule.NewResource,
}

var dataSources = []func() datasource.DataSource{
	signinrule.NewDataSource,
	signinrules.NewDataSource,
}
