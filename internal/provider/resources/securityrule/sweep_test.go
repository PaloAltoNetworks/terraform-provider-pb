// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package securityrule_test

import (
	"context"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"

	"github.com/PaloAltoNetworks/terraform-provider-prismabrowser/internal/provider/acctest"
	"github.com/PaloAltoNetworks/terraform-provider-prismabrowser/internal/provider/resources/securityrule"
	"github.com/PaloAltoNetworks/terraform-provider-prismabrowser/internal/provider/resources/securitysection"
	"github.com/PaloAltoNetworks/terraform-provider-prismabrowser/internal/provider/shared"
)

func TestMain(m *testing.M) {
	resource.TestMain(m)
}

// Both sweepers for this policy family are registered here, not one per
// package. Sweepers register per test binary, so a dependency naming one in
// another package is never found.
//
// Rules go first: a section still holding them cannot be deleted.
func init() {
	resource.AddTestSweepers("prismabrowser_security_rule", &resource.Sweeper{
		Name: "prismabrowser_security_rule",
		F:    sweepRules,
	})

	resource.AddTestSweepers("prismabrowser_security_section", &resource.Sweeper{
		Name:         "prismabrowser_security_section",
		Dependencies: []string{"prismabrowser_security_rule"},
		F:            sweepSections,
	})
}

func sweepRules(string) error {
	ctx := context.Background()

	c, err := acctest.SweepClient()
	if err != nil {
		return err
	}

	api := securityrule.NewAPI(c)
	return acctest.SweepPolicy(ctx, c, shared.SecurityPath, "Rule", func(id string) error {
		return api.Delete(ctx, id)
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
