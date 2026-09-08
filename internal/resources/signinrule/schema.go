// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package signinrule

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/resource/schema"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/core"
	gen "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/resource_sign_in_rule"
)

// Schema is the generated schema plus the overrides below. Each override says
// what the generator got wrong and what breaks without it; an override with no
// such comment is one nobody can safely remove later.
func Schema(ctx context.Context) schema.Schema {
	s := gen.SignInRuleResourceSchema(ctx)

	// description is generated Optional+Computed because the spec marks it
	// optional and the generator adds Computed by default. Nothing server-side
	// assigns it, and Computed tells Terraform core the provider owns the value,
	// so removing it from configuration is silently ignored and it can never be
	// cleared. Dropping Computed makes a null config mean what it says;
	// StateFromAPI already normalises the API's "" back to null.
	core.Optional(&s, "description")

	// positioning is a placement directive the API accepts on write and never
	// returns. Left Optional+Computed, an unset one stays unknown after apply and
	// Terraform rejects the result — so Computed comes off the whole subtree,
	// not just the root.
	core.OptionalTree(&s, "positioning")

	// id only, and deliberately not priority. The server reassigns priority
	// whenever the rule moves, so anchoring it to prior state plans a stale
	// value that the apply then contradicts ("inconsistent result after
	// apply" — it came back 1 -> 35 the first time this was tried).
	core.UseStateForUnknown(&s, "id")

	return s
}
