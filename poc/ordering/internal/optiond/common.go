// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package optiond

import (
	"fmt"

	"github.com/hashicorp/terraform-plugin-framework/diag"

	"example.com/terraform-provider-orderpoc/internal/mockapi"
)

// requirePositions fails the plan when the provider is not configured with
// the positions extension: option D does not run on today's API.
func requirePositions(c *mockapi.Client, diags *diag.Diagnostics) {
	if c != nil && !c.Enabled(mockapi.ExtPositions) {
		diags.AddError("Option D needs the positions extension",
			"Option D's containers store each item's position on the server, which today's API cannot do. "+
				"Add \"positions\" to the provider's extensions.")
	}
}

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
