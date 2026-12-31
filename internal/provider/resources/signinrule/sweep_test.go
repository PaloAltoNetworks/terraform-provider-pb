// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package signinrule_test

import (
	"context"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"

	"github.com/PaloAltoNetworks/terraform-provider-prismabrowser/internal/provider/acctest"
	"github.com/PaloAltoNetworks/terraform-provider-prismabrowser/internal/provider/resources/signinrule"
	"github.com/PaloAltoNetworks/terraform-provider-prismabrowser/internal/provider/resources/signinsection"
	"github.com/PaloAltoNetworks/terraform-provider-prismabrowser/internal/provider/shared"
)

// TestMain parses -sweep and runs the registered sweepers.
func TestMain(m *testing.M) {
	resource.TestMain(m)
}

// Both sweepers for this policy family are registered here, not one per
// resource package. Sweepers are registered per test binary, so a dependency
// naming a sweeper in another package is never found — the rule sweeper has to
// live alongside the section sweeper for the ordering to hold.
//
// Rules go first: a section still holding them cannot be deleted.
func init() {
	resource.AddTestSweepers("prismabrowser_sign_in_rule", &resource.Sweeper{
		Name: "prismabrowser_sign_in_rule",
		F:    sweepRules,
	})

	resource.AddTestSweepers("prismabrowser_sign_in_section", &resource.Sweeper{
		Name:         "prismabrowser_sign_in_section",
		Dependencies: []string{"prismabrowser_sign_in_rule"},
		F:            sweepSections,
	})
}

func sweepRules(string) error {
	ctx := context.Background()

	c, err := acctest.SweepClient()
	if err != nil {
		return err
	}

	api := signinrule.NewAPI(c)
	return acctest.SweepPolicy(ctx, c, shared.SignInPath, "Rule", func(id string) error {
		return api.Delete(ctx, id)
	})
}

func sweepSections(string) error {
	ctx := context.Background()

	c, err := acctest.SweepClient()
	if err != nil {
		return err
	}

	api := signinsection.NewAPI(c)
	return acctest.SweepPolicy(ctx, c, shared.SignInPath, "Section", func(id string) error {
		return api.Delete(ctx, id)
	})
}
