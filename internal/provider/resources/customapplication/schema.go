// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package customapplication

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/resource/schema"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/core"
	gen "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/resource_custom_application"
)

// Schema is the generated schema plus overrides. Give each override a comment
// saying what breaks without it — CONTRIBUTING.md explains the two the generator
// gets wrong most often.
func Schema(ctx context.Context) schema.Schema {
	s := gen.CustomApplicationResourceSchema(ctx)

	// TODO: core.Optional for attributes that must be clearable.

	// Assigned once and never changed. Do not do this to a value the server
	// recomputes — the apply then contradicts the plan.
	core.UseStateForUnknown(&s, "id")

	return s
}
