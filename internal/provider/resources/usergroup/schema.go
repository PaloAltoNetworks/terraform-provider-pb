// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package usergroup

import (
	"context"
	"fmt"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/setdefault"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/core"
	gen "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/resource_user_group"
)

// Schema is the generated schema plus overrides. Give each override a comment
// saying what breaks without it — CONTRIBUTING.md explains the two the generator
// gets wrong most often.
func Schema(ctx context.Context) schema.Schema {
	s := gen.UserGroupResourceSchema(ctx)

	// Without a default, an omitted user_ids plans as unknown and the empty group reads back as null or [], which Terraform rejects as a plan mismatch.
	// With it, removing user_ids from the config plans an empty set and empties the group.
	ids, ok := s.Attributes["user_ids"].(schema.SetAttribute)
	if !ok {
		panic(fmt.Sprintf("user_ids is %T in the generated schema, want a set attribute", s.Attributes["user_ids"]))
	}
	ids.Default = setdefault.StaticValue(types.SetValueMust(types.StringType, []attr.Value{}))
	s.Attributes["user_ids"] = ids

	// Assigned once and never changed. Do not do this to a value the server
	// recomputes — the apply then contradicts the plan.
	core.UseStateForUnknown(&s, "id")

	return s
}
