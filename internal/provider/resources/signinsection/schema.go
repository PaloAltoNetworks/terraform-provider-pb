// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package signinsection

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/resource/schema"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/core"
	gen "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/resource_sign_in_section"
)

// Schema is the generated schema plus overrides.
func Schema(ctx context.Context) schema.Schema {
	s := gen.SignInSectionResourceSchema(ctx)

	// id is assigned once and never changes. Not priority: the server reassigns
	// it whenever anything above the section moves.
	core.UseStateForUnknown(&s, "id")

	// The API trims name on update (not on create), so untrimmed would not
	// match the configuration after the next rename. Measured on staging.
	core.RejectUntrimmed(&s, "name")

	return s
}
