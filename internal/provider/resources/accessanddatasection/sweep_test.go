// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package accessanddatasection_test

import (
	"context"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/provider/acctest"
	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/provider/resources/accessanddatarule"
	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/provider/resources/accessanddatasection"
	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/provider/shared"
)

// TestMain parses -sweep and runs the registered sweepers.
func TestMain(m *testing.M) {
	resource.TestMain(m)
}

// Both sweepers for this policy family are registered here, not one per package. Sweepers are registered
// per test binary, so a dependency naming a sweeper in another package is never found, and the rule
// sweeper has to live alongside the section sweeper for the ordering to hold. A rule exists only inside a
// section now, so this is the package that owns both.
//
// Rules go first: a section still holding them cannot be deleted.
func init() {
	resource.AddTestSweepers("pb_access_and_data_rule", &resource.Sweeper{
		Name: "pb_access_and_data_rule",
		F:    sweepRules,
	})

	resource.AddTestSweepers("pb_access_and_data_section", &resource.Sweeper{
		Name:         "pb_access_and_data_section",
		Dependencies: []string{"pb_access_and_data_rule"},
		F:            sweepSections,
	})
}

func sweepRules(string) error {
	ctx := context.Background()

	c, err := acctest.SweepClient()
	if err != nil {
		return err
	}

	api := accessanddatarule.NewAPI(c)
	return acctest.SweepPolicy(ctx, c, shared.AccessAndDataPath, "Rule", func(id string) error {
		return api.Delete(ctx, id)
	})
}

func sweepSections(string) error {
	ctx := context.Background()

	c, err := acctest.SweepClient()
	if err != nil {
		return err
	}

	api := accessanddatasection.NewAPI(c)
	return acctest.SweepPolicy(ctx, c, shared.AccessAndDataPath, "Section", func(id string) error {
		return api.Delete(ctx, id)
	})
}
