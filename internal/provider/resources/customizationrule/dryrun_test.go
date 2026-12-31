// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package customizationrule_test

import (
	"fmt"
	"regexp"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/knownvalue"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
	"github.com/hashicorp/terraform-plugin-testing/tfjsonpath"

	"github.com/PaloAltoNetworks/terraform-provider-prismabrowser/internal/provider/acctest"
)

// planned asserts a value in the plan, with a dotted attribute path as check uses.
func planned(attribute string, want knownvalue.Check) plancheck.PlanCheck {
	return plancheck.ExpectKnownValue(address, jsonPath(attribute), want)
}

// The plan carries the server's resolved values. Only the id of a new rule stays unknown, because the
// server cannot know it before creating the rule. Terraform fails the apply itself if any value
// planned as known differs from what the apply stores, which is the check that the dry run and a real
// write agree.
func TestAccCustomizationRule_planDryRun(t *testing.T) {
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
						planned("controls.deployment_upgrade.expedite_critical_security_updates", knownvalue.Bool(true)),
						planned("controls.home_page.recommended", knownvalue.Bool(false)),
						planned("controls.home_page.show_home_page_button", knownvalue.Bool(false)),
						planned("scope.device_groups.is_any", knownvalue.Bool(true)),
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
						planned("controls.home_page.recommended", knownvalue.Bool(false)),
					},
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
		},
	})
}

// Removing a line plans a reset to what the server stores without it. description and scope used to
// be pinned to the prior state, so removing them planned no change and the old values stayed on the
// server. A value inside a control resets too: the customization PUT replaces the whole control.
func TestAccCustomizationRule_planDryRunRemovedValues(t *testing.T) {
	name := acctest.RandName()

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheck(t) },
		ProtoV6ProviderFactories: acctest.ProviderFactories,
		CheckDestroy:             checkDestroy(t),
		Steps: []resource.TestStep{
			{
				Config: configBasic(name),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
			{
				Config: configRule(name, `
    incognito          = { action = "block" }
    deployment_upgrade = { mode = "lts" }
`),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{
						plancheck.ExpectResourceAction(address, plancheck.ResourceActionUpdate),
						planned("description", knownvalue.Null()),
						planned("scope.locations.is_any", knownvalue.Bool(true)),
						planned("controls.home_page", knownvalue.Null()),
						planned("controls.deployment_upgrade.patch_delay_days", knownvalue.Null()),
						planned("controls.deployment_upgrade.expedite_critical_security_updates", knownvalue.Null()),
					},
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
		},
	})
}

// The plan shows what the server fills in inside a configured control, where it used to show
// "(known after apply)".
func TestAccCustomizationRule_planDryRunServerDefaults(t *testing.T) {
	name := acctest.RandName()

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheck(t) },
		ProtoV6ProviderFactories: acctest.ProviderFactories,
		CheckDestroy:             checkDestroy(t),
		Steps: []resource.TestStep{
			{
				Config: configRule(name, `
    deployment_upgrade = { mode = "default" }
    background_image   = { mode = "defaultBackground" }
`),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{
						planned("controls.deployment_upgrade.grace_period_hours", knownvalue.Int64Exact(4)),
						planned("controls.background_image.invert_logo_color", knownvalue.Bool(false)),
						planned("description", knownvalue.Null()),
					},
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
		},
	})
}

// A rule only the server rejects fails the plan with the server's message, before anything is written.
// validations.go does not know the custom_texts triggers; the server does.
func TestAccCustomizationRule_planDryRunServerRejects(t *testing.T) {
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheck(t) },
		ProtoV6ProviderFactories: acctest.ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: configRule(acctest.RandName(), `
    custom_texts = {
      mode      = "customizeTexts"
      overrides = [{ trigger = "blockPage", title = "Blocked" }]
    }
`),
				PlanOnly:    true,
				ExpectError: regexp.MustCompile(`unknown\s+trigger`),
			},
		},
	})
}

// configRule is a rule with the given control lines and nothing else configured.
func configRule(name, controls string) string {
	return fmt.Sprintf(`
resource "prismabrowser_customization_rule" "test" {
  name = %[1]q
  mode = "disabled"

  controls = {
%[2]s  }
}
`, name, controls)
}
