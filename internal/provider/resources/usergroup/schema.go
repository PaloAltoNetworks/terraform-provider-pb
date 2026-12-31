// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package usergroup

import (
	"context"
	"fmt"
	"regexp"

	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/setdefault"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/PaloAltoNetworks/terraform-provider-prisma-browser/internal/core"
	gen "github.com/PaloAltoNetworks/terraform-provider-prisma-browser/internal/generated/resource_user_group"
)

// Schema is the generated schema plus overrides. Give each override a comment
// saying what breaks without it — CONTRIBUTING.md explains the two the generator
// gets wrong most often.
func Schema(ctx context.Context) schema.Schema {
	s := gen.UserGroupResourceSchema(ctx)

	// Required does not stop name = "" or a name padded with whitespace. Reject
	// both at plan time, naming the attribute, instead of at apply.
	name, ok := s.Attributes["name"].(schema.StringAttribute)
	if !ok {
		panic(fmt.Sprintf("name is %T in the generated schema, want a string attribute", s.Attributes["name"]))
	}
	name.Validators = append(name.Validators,
		stringvalidator.LengthAtLeast(1),
		stringvalidator.RegexMatches(regexp.MustCompile(`^(\S([\s\S]*\S)?)?$`), "must not have leading or trailing whitespace"),
	)
	s.Attributes["name"] = name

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
