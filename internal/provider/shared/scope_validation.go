// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package shared

import (
	"context"
	"fmt"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/types/basetypes"
)

// scopeDimensions maps each dimension to the id lists it carries. Every rule
// family shares this shape, so one table serves all four.
var scopeDimensions = map[string][]string{
	"device_groups": {"device_groups"},
	"locations":     {"locations"},
	"private_ips":   {"private_ips"},
	"public_ips":    {"public_ips"},
	"users":         {"users", "user_groups"},
}

// ValidateScope rejects a dimension that says "any" while also naming ids.
//
// The two mean opposite things and the API keeps only one of them, so a
// configuration holding both is a mistake worth reporting rather than
// resolving. Call it from the resource's ValidateConfig; it reads the
// configuration and never alters the plan.
func ValidateScope(ctx context.Context, scope basetypes.ObjectValue, diags *diag.Diagnostics) {
	if scope.IsNull() || scope.IsUnknown() {
		return
	}

	for name, lists := range scopeDimensions {
		dimension, ok := scope.Attributes()[name].(basetypes.ObjectValue)
		if !ok || dimension.IsNull() || dimension.IsUnknown() {
			continue
		}

		isAny, _ := dimension.Attributes()["is_any"].(basetypes.BoolValue)
		if isAny.IsNull() || isAny.IsUnknown() || !isAny.ValueBool() {
			continue
		}

		for _, list := range lists {
			if configuredLength(dimension, list) == 0 {
				continue
			}
			diags.AddAttributeError(
				path.Root("scope").AtName(name),
				"Conflicting scope dimension",
				fmt.Sprintf(
					"scope.%s sets is_any = true and also lists %s. A dimension is either "+
						"every entity or the ones named, not both.\n\n"+
						"Remove is_any to scope to the listed ids, or remove %s to apply to all.",
					name, list, list),
			)
		}
	}
}

// configuredLength is the number of ids the practitioner wrote. Null and
// unknown both count as none: unknown means it came from a resource that does
// not exist yet, which says nothing about whether it conflicts.
func configuredLength(dimension basetypes.ObjectValue, list string) int {
	v, ok := dimension.Attributes()[list].(basetypes.ListValue)
	if !ok || v.IsNull() || v.IsUnknown() {
		return 0
	}
	return len(v.Elements())
}
