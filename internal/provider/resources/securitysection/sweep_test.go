// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package securitysection_test

import (
	"context"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/provider/acctest"
	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/provider/resources/securitysection"
	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/provider/shared"
)

func TestMain(m *testing.M) {
	resource.TestMain(m)
}

// Registered here only because pb_security_rule does not exist yet. Sweepers
// register per test binary, so a dependency naming one in another package is
// never found — when the rule lands, move this into its package and declare
// Dependencies on the rule sweeper, as accessanddatarule does. A section
// holding rules cannot be deleted, so the ordering has to hold.
func init() {
	resource.AddTestSweepers("pb_security_section", &resource.Sweeper{
		Name: "pb_security_section",
		F:    sweepSections,
	})
}

func sweepSections(string) error {
	ctx := context.Background()

	c, err := acctest.SweepClient()
	if err != nil {
		return err
	}

	api := securitysection.NewAPI(c)
	return acctest.SweepPolicy(ctx, c, shared.SecurityPath, "Section", func(id string) error {
		return api.Delete(ctx, id)
	})
}
