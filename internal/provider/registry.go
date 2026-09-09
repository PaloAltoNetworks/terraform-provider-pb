// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/resource"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/datasources/signinrules"
	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/resources/signinrule"
)

// The registry: one entry per package. pbgen edits this file, inserting each
// scaffolded constructor in order, so it is not normally hand-edited.
//
// `go run ./cmd/pbgen list` shows what is still to be migrated onto
// internal/core; sign_in_rule is the reference implementation.

var resources = []func() resource.Resource{
	signinrule.NewResource,
}

var dataSources = []func() datasource.DataSource{
	signinrule.NewDataSource,
	signinrules.NewDataSource,
}
