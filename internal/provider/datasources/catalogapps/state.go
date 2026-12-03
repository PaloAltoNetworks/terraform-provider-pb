// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package catalogapps

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

// state is the data source's whole state: the name searched for and the rows found.
type state struct {
	Name string        `tfsdk:"name"`
	Data []Application `tfsdk:"data"`
}

// StateFromAPI reflects the search result into the schema's own object type.
// The Application tags carry the attribute names, so nothing is mapped by hand.
//
// An empty tags or urls reads back as an empty list: a nil slice reflects to null.
func StateFromAPI(ctx context.Context, schemaType types.ObjectType, name string, apps []Application, diags *diag.Diagnostics) types.Object {
	for i := range apps {
		if apps[i].Tags == nil {
			apps[i].Tags = []Tag{}
		}
		if apps[i].Urls == nil {
			apps[i].Urls = []string{}
		}
	}
	obj, d := types.ObjectValueFrom(ctx, schemaType.AttrTypes, state{Name: name, Data: apps})
	diags.Append(d...)
	return obj
}
