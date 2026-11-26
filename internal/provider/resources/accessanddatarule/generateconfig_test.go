// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package accessanddatarule_test

import (
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/provider/acctest"
)

// A rule read back from the API must generate a configuration that plans clean, which is what
// terraform plan -generate-config-out does for an exported policy (TW-58537).
func TestAccAccessAndDataRule_generateConfigRoundTrip(t *testing.T) {
	tests := map[string]string{
		"minimal rule": ``,
		"rule with controls": `
  access = { action = "allow", mfa_required = false }
  data_controls = {
    camera = { action = "block" }
    clipboard = {
      data_in = { active = true, action = "block", exclude_omnibox = true }
    }
    webpage_watermarking = {
      action   = "enable"
      settings = { opacity_percentage = 40, density_level = "high" }
    }
  }
  tracking = { log_level = "enhanced" }
`,
		"rule with values the server does not return": `
  access = {
    action        = "allow"
    webpage_frame = { color = "#F01370", text = "" }
  }
  tracking = { log_level = "on", should_log_query_params = false, data_snippet = false }
`,
	}

	for name, body := range tests {
		t.Run(name, func(t *testing.T) {
			resource.Test(t, resource.TestCase{
				PreCheck:                 func() { acctest.PreCheck(t) },
				ProtoV6ProviderFactories: acctest.ProviderFactories,
				CheckDestroy:             checkDestroy(t),
				Steps: []resource.TestStep{
					{
						Config: configRule(acctest.RandName(), body),
					},
					{
						ResourceName:    address,
						ImportState:     true,
						ImportStateKind: resource.ImportBlockWithID,
						GenerateConfig:  true,
						ImportPlanChecks: resource.ImportPlanChecks{
							PreApply: []plancheck.PlanCheck{
								plancheck.ExpectResourceAction(address, plancheck.ResourceActionNoop),
							},
						},
					},
				},
			})
		})
	}
}
