// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package securitysection

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/resource/schema"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/core"
	gen "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/resource_security_section"
)

func Schema(ctx context.Context) schema.Schema {
	s := gen.SecuritySectionResourceSchema(ctx)

	// id is assigned once and never changes.
	core.UseStateForUnknown(&s, "id")

	return s
}
