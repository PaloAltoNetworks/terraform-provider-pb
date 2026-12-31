// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package catalogapp

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

// StateFromAPI reflects the application into the schema's own object type.
// The Application tags carry the attribute names, so nothing is mapped by hand.
//
// An empty tags or urls reads back as an empty list: a nil slice reflects to null.
func StateFromAPI(ctx context.Context, schemaType types.ObjectType, app Application, diags *diag.Diagnostics) types.Object {
	if app.Tags == nil {
		app.Tags = []Tag{}
	}
	if app.Urls == nil {
		app.Urls = []string{}
	}
	obj, d := types.ObjectValueFrom(ctx, schemaType.AttrTypes, app)
	diags.Append(d...)
	return obj
}
