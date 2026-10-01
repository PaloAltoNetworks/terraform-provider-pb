// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package accessanddatasection

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/resource/schema"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/core"
	gen "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/resource_access_and_data_section"
)

// Schema is the generated schema plus overrides. Give each override a comment
// saying what breaks without it — CONTRIBUTING.md explains the two the generator
// gets wrong most often.
func Schema(ctx context.Context) schema.Schema {
	s := gen.AccessAndDataSectionResourceSchema(ctx)

	// No core.Optional overrides: name is Required, and id and priority are
	// Computed-only. There is no Optional+Computed attribute to correct.

	// id is assigned once and never changes. Not priority: the server reassigns
	// it whenever anything above the section moves.
	core.UseStateForUnknown(&s, "id")

	return s
}
