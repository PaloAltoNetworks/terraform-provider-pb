// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package accessanddatarule_test

import (
	"regexp"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/provider/acctest"
)

// Values the API accepts but does not return still apply and plan empty; import cannot recover them.
func TestAccAccessAndDataRule_valuesTheServerDoesNotReturn(t *testing.T) {
	tests := map[string]struct {
		body          string
		importIgnores []string
	}{
		"empty webpage frame text": {
			body: `
  access = {
    action        = "allow"
    webpage_frame = { color = "#F01370", text = "" }
  }
`,
			importIgnores: []string{"access.webpage_frame.text"},
		},
		"open in prisma browser set to false": {
			body: `
  access = {
    action                 = "allow"
    open_in_prisma_browser = { redirect_to_prisma_browser = false }
  }
`,
			importIgnores: []string{
				"access.open_in_prisma_browser.%",
				"access.open_in_prisma_browser.redirect_to_prisma_browser",
			},
		},
		"false tracking flags at off": {
			body: `
  tracking = {
    log_level               = "off"
    should_log_query_params = false
    session_recording       = false
    data_snippet            = false
    evidence_storage        = false
  }
`,
			importIgnores: []string{
				"tracking.should_log_query_params",
				"tracking.data_snippet",
				"tracking.evidence_storage",
			},
		},
		"false tracking flags at on": {
			body: `
  tracking = {
    log_level               = "on"
    should_log_query_params = false
    session_recording       = false
    data_snippet            = false
    evidence_storage        = false
  }
`,
			importIgnores: []string{
				"tracking.data_snippet",
				"tracking.evidence_storage",
			},
		},
		"false tracking flags at enhanced": {
			body: `
  tracking = {
    log_level               = "enhanced"
    should_log_query_params = false
    session_recording       = false
    data_snippet            = false
    evidence_storage        = false
  }
`,
			importIgnores: []string{
				"tracking.should_log_query_params",
				"tracking.data_snippet",
				"tracking.evidence_storage",
			},
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			resource.Test(t, resource.TestCase{
				PreCheck:                 func() { acctest.PreCheck(t) },
				ProtoV6ProviderFactories: acctest.ProviderFactories,
				CheckDestroy:             checkDestroy(t),
				Steps: []resource.TestStep{
					{
						Config: configRule(acctest.RandName(), tt.body),
						ConfigPlanChecks: resource.ConfigPlanChecks{
							PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
						},
					},
					{
						ResourceName:            address,
						ImportState:             true,
						ImportStateVerify:       true,
						ImportStateVerifyIgnore: tt.importIgnores,
					},
				},
			})
		})
	}
}

// The server's dry run rejects these at plan time with its own message, so a bad rule never reaches apply. Messages are matched on their stable keywords only.
func TestAccAccessAndDataRule_planRejectsWhatTheServerRejects(t *testing.T) {
	tests := map[string]struct {
		body    string
		message string
	}{
		"block rule with data controls": {
			body: `
  access = { action = "block" }
  data_controls = { camera = { action = "block" } }
`,
			message: `cannot be combined`,
		},
		"gen ai prompt logging true without the gen ai prompt control": {
			body: `
  tracking = { log_level = "on", should_log_gen_ai_prompt = true }
`,
			message: `shouldLogGenAiPrompt`,
		},
		// The server counts an explicit false as set, so it is rejected too.
		"gen ai prompt logging false without the gen ai prompt control": {
			body: `
  tracking = { log_level = "on", should_log_gen_ai_prompt = false }
`,
			message: `shouldLogGenAiPrompt`,
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			resource.Test(t, resource.TestCase{
				PreCheck:                 func() { acctest.PreCheck(t) },
				ProtoV6ProviderFactories: acctest.ProviderFactories,
				CheckDestroy:             checkDestroy(t),
				Steps: []resource.TestStep{
					{
						Config:      configRule(acctest.RandName(), tt.body),
						PlanOnly:    true,
						ExpectError: regexp.MustCompile(tt.message),
					},
				},
			})
		})
	}
}
