// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package shared

import (
	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-framework/types/basetypes"

	"github.com/PaloAltoNetworks/terraform-provider-prisma-browser/internal/core"
)

// SectionRef is the {id,name} object a rule's GET returns for the section it
// belongs to. Both fields are nullable, and the whole object is absent for a
// rule sitting at top level in no section.
type SectionRef struct {
	Id   *string `json:"id"`
	Name *string `json:"name"`
}

// SectionToState builds the state section. A nil ref — a rule in no section —
// gives a null object rather than an object of nulls; the two are different
// values to Terraform and returning the wrong one plans a permanent diff.
func SectionToState(s *SectionRef, attrTypes map[string]attr.Type, diags *diag.Diagnostics) basetypes.ObjectValue {
	if s == nil {
		return types.ObjectNull(attrTypes)
	}
	v, d := types.ObjectValue(attrTypes, map[string]attr.Value{
		"id":   core.StringOrNull(s.Id),
		"name": core.StringOrNull(s.Name),
	})
	diags.Append(d...)
	return v
}
