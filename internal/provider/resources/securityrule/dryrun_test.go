// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package securityrule_test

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
func TestAccSecurityRule_planDryRun(t *testing.T) {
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
						planned("controls.session_refresh.max_session_duration", knownvalue.StringExact("7days")),
						planned("controls.session_refresh.on_browser_closed", knownvalue.Bool(false)),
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
						planned("controls.session_refresh.max_session_duration", knownvalue.StringExact("7days")),
					},
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
		},
	})
}

// Removing a line plans what the server will do with it. description resets: it used to be pinned to
// the prior state, so removing it planned no change and the old text stayed on the server. A value
// inside a control whose action is unchanged keeps its stored value, because the server's PUT starts
// from the stored control (browser_lock.go in cloud-apps); the plan says so instead of promising a reset.
func TestAccSecurityRule_planDryRunRemovedValues(t *testing.T) {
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
    cast = { action = "block" }
    browser_lock = { action = "enable" }
`),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{
						plancheck.ExpectResourceAction(address, plancheck.ResourceActionUpdate),
						planned("description", knownvalue.Null()),
						planned("controls.session_refresh", knownvalue.Null()),
						planned("controls.browser_lock.idle_timeout_minutes", knownvalue.Int64Exact(15)),
					},
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
		},
	})
}

// The schema carries no static defaults any more: the plan shows what the server fills in. incognito
// shows false, the server's value, where the removed schema default said true.
func TestAccSecurityRule_planDryRunServerDefaults(t *testing.T) {
	name := acctest.RandName()

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheck(t) },
		ProtoV6ProviderFactories: acctest.ProviderFactories,
		CheckDestroy:             checkDestroy(t),
		Steps: []resource.TestStep{
			{
				Config: configRule(name, `
    authentication_factor = {
      method            = "identityProvider"
      identity_provider = {}
    }
`),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{
						planned("controls.authentication_factor.identity_provider.incognito", knownvalue.Bool(false)),
						planned("controls.authentication_factor.identity_provider.force_reauthentication", knownvalue.Bool(true)),
						planned("controls.authentication_factor.identity_provider.profile_source", knownvalue.StringExact("useConfiguredAuthProfile")),
					},
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
		},
	})
}

// A rule only the server rejects fails the plan with the server's message, before anything is written.
// trusted_certificate_authorities needs a mode; the provider no longer fills one in.
func TestAccSecurityRule_planDryRunServerRejects(t *testing.T) {
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheck(t) },
		ProtoV6ProviderFactories: acctest.ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: configRule(acctest.RandName(), `
    trusted_certificate_authorities = {}
`),
				PlanOnly:    true,
				ExpectError: regexp.MustCompile(`mode\s+\(field\s+required\)`),
			},
		},
	})
}

// configRule is a rule with the given control lines and nothing else configured.
func configRule(name, controls string) string {
	return fmt.Sprintf(`
resource "prismabrowser_security_rule" "test" {
  name = %[1]q
  mode = "disabled"

  controls = {
%[2]s  }
}
`, name, controls)
}
