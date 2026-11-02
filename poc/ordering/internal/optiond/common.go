// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package optiond

import (
	"fmt"

	"github.com/hashicorp/terraform-plugin-framework/diag"

	"example.com/terraform-provider-orderpoc/internal/mockapi"
)

func configure(data any, diags *diag.Diagnostics) *mockapi.Client {
	if data == nil {
		return nil
	}
	c, ok := data.(*mockapi.Client)
	if !ok {
		diags.AddError("Unexpected provider data", fmt.Sprintf("got %T", data))
	}
	return c
}
