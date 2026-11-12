// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package accessanddatarule_test

import (
	"regexp"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/knownvalue"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
	"github.com/hashicorp/terraform-plugin-testing/tfjsonpath"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/provider/acctest"
)

// The plan carries the server's resolved values. Only the id of a new rule stays unknown, because the
// server cannot know it before creating the rule. Terraform fails the apply itself if any value
// planned as known differs from what the apply stores, which is the check that the dry run and a real
// write agree.
func TestAccAccessAndDataRule_planDryRun(t *testing.T) {
	name := acctest.RandName()

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheck(t) },
		ProtoV6ProviderFactories: acctest.ProviderFactories,
		CheckDestroy:             checkDestroy(t),
		Steps: []resource.TestStep{
			{
				Config: configBasic(name),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{
						plancheck.ExpectUnknownValue(address, tfjsonpath.New("id")),
						plancheck.ExpectKnownValue(address, tfjsonpath.New("scope"), emptyScope()),
						plancheck.ExpectKnownValue(address, tfjsonpath.New("authentication_state"), knownvalue.StringExact("authenticated")),
						plancheck.ExpectKnownValue(address, tfjsonpath.New("tracking").AtMapKey("log_level"), knownvalue.StringExact("off")),
					},
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
			{
				Config: configUpdated(name),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{
						plancheck.ExpectResourceAction(address, plancheck.ResourceActionUpdate),
						plancheck.ExpectKnownValue(address, tfjsonpath.New("id"), knownvalue.NotNull()),
						plancheck.ExpectKnownValue(address, tfjsonpath.New("scope"), emptyScope()),
					},
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
		},
	})
}

// Moving the log level changes which tracking fields the server returns. The plan has to know that before
// the apply, which attribute-level pinning of the prior value could not.
func TestAccAccessAndDataRule_planDryRunTrackingLevel(t *testing.T) {
	name := acctest.RandName()

	withLevel := func(level string) string {
		return configRule(name, `  tracking = { log_level = "`+level+`" }
`)
	}

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheck(t) },
		ProtoV6ProviderFactories: acctest.ProviderFactories,
		CheckDestroy:             checkDestroy(t),
		Steps: []resource.TestStep{
			{
				Config: withLevel("off"),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
			{
				Config: withLevel("on"),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{
						plancheck.ExpectResourceAction(address, plancheck.ResourceActionUpdate),
						plancheck.ExpectKnownValue(address, tfjsonpath.New("tracking").AtMapKey("should_log_query_params"), knownvalue.NotNull()),
					},
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
		},
	})
}

// Defaults the server accepts but does not store: an inactive clipboard direction, and a false
// mfa_required. They stay in state as written, so the apply succeeds and the next plan is empty.
// An import cannot recover the omitted direction, so its verification ignores it.
func TestAccAccessAndDataRule_planDryRunConfiguredDefaults(t *testing.T) {
	name := acctest.RandName()
	config := configRule(name, `
  access = { action = "allow", mfa_required = false }
  data_controls = {
    clipboard = {
      data_in  = { active = true, action = "block" }
      data_out = { active = false }
    }
  }
`)

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheck(t) },
		ProtoV6ProviderFactories: acctest.ProviderFactories,
		CheckDestroy:             checkDestroy(t),
		Steps: []resource.TestStep{
			{
				Config: config,
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{
						plancheck.ExpectKnownValue(address, tfjsonpath.New("data_controls").AtMapKey("clipboard").AtMapKey("data_out").AtMapKey("active"), knownvalue.Bool(false)),
						plancheck.ExpectKnownValue(address, tfjsonpath.New("access").AtMapKey("mfa_required"), knownvalue.Bool(false)),
					},
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
			{
				ResourceName:            address,
				ImportState:             true,
				ImportStateVerify:       true,
				ImportStateVerifyIgnore: []string{"data_controls.clipboard.data_out"},
			},
		},
	})
}

// GET reports only the action of a pre-login rule. The plan must say the same.
func TestAccAccessAndDataRule_planDryRunPrelogin(t *testing.T) {
	name := acctest.RandName()

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheck(t) },
		ProtoV6ProviderFactories: acctest.ProviderFactories,
		CheckDestroy:             checkDestroy(t),
		Steps: []resource.TestStep{
			{
				Config: configRule(name, `
  authentication_state = "unauthenticated"
  access = { action = "allow" }
`),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{
						plancheck.ExpectKnownValue(address, tfjsonpath.New("access").AtMapKey("mfa_required"), knownvalue.Null()),
					},
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
		},
	})
}

// A rule only the server rejects fails the plan with the server's message, before anything is written.
func TestAccAccessAndDataRule_planDryRunServerRejects(t *testing.T) {
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheck(t) },
		ProtoV6ProviderFactories: acctest.ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: configRule(acctest.RandName(), `
  data_controls = {
    clipboard = {
      data_in  = { active = false }
      data_out = { active = false }
    }
  }
`),
				PlanOnly:    true,
				ExpectError: regexp.MustCompile(`at\s+least\s+one\s+of\s+dataIn\.active\s+or\s+dataOut\.active\s+must\s+be\s+true`),
			},
		},
	})
}
