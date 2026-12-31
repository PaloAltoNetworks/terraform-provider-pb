// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package accessanddatarule_test

import (
	"regexp"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"

	"github.com/PaloAltoNetworks/terraform-provider-prisma-browser/internal/provider/acctest"
)

// Values the API accepts and leaves out of the GET apply and plan empty: the decode restores
// should_log_query_params, and data_snippet and evidence_storage are kept from the configuration
// (omitted.go). An import has no configuration to keep them from, so it reads those two as null.
func TestAccAccessAndDataRule_valuesTheServerDoesNotReturn(t *testing.T) {
	tests := map[string]string{
		"false tracking flags at off": `
  tracking = {
    log_level               = "off"
    should_log_query_params = false
    session_recording       = false
    data_snippet            = false
    evidence_storage        = false
  }
`,
		"false tracking flags at anonymized": `
  tracking = {
    log_level               = "anonymized"
    should_log_query_params = false
    session_recording       = false
    data_snippet            = false
    evidence_storage        = false
  }
`,
		"false tracking flags at on": `
  tracking = {
    log_level               = "on"
    should_log_query_params = false
    session_recording       = false
    data_snippet            = false
    evidence_storage        = false
  }
`,
		"false tracking flags at enhanced": `
  tracking = {
    log_level               = "enhanced"
    should_log_query_params = false
    session_recording       = false
    data_snippet            = false
    evidence_storage        = false
  }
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
						ConfigPlanChecks: resource.ConfigPlanChecks{
							PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
						},
					},
					{
						ResourceName:            address,
						ImportState:             true,
						ImportStateVerify:       true,
						ImportStateVerifyIgnore: []string{"tracking.data_snippet", "tracking.evidence_storage"},
					},
				},
			})
		})
	}
}

// redirect_to_prisma_browser = false makes the GET drop the whole block. The configured block is kept
// in state (omitted.go), so the apply succeeds and the next plan is empty. An import, with no
// configuration to keep, reads no block, which on the server means the same.
func TestAccAccessAndDataRule_openInPrismaBrowserWithoutRedirect(t *testing.T) {
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheck(t) },
		ProtoV6ProviderFactories: acctest.ProviderFactories,
		CheckDestroy:             checkDestroy(t),
		Steps: []resource.TestStep{
			{
				Config: configRule(acctest.RandName(), `
  access = {
    action                 = "allow"
    open_in_prisma_browser = { redirect_to_prisma_browser = false }
  }
`),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
			{
				ResourceName:      address,
				ImportState:       true,
				ImportStateVerify: true,
				ImportStateVerifyIgnore: []string{
					"access.open_in_prisma_browser.%",
					"access.open_in_prisma_browser.redirect_to_prisma_browser",
				},
			},
		},
	})
}

// before_download = { mfa_required = false } makes the GET drop the whole block. The configured block
// is kept in state (omitted.go), so the apply succeeds and the next plan is empty. An import reads no
// block, which on the server means the same.
func TestAccAccessAndDataRule_beforeDownloadWithOnlyMfaRequiredFalse(t *testing.T) {
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheck(t) },
		ProtoV6ProviderFactories: acctest.ProviderFactories,
		CheckDestroy:             checkDestroy(t),
		Steps: []resource.TestStep{
			{
				Config: configRule(acctest.RandName(), `
  data_controls = {
    file_protection = {
      file_download = {
        action          = "allow"
        before_download = { mfa_required = false }
      }
    }
  }
`),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
			{
				ResourceName:      address,
				ImportState:       true,
				ImportStateVerify: true,
				ImportStateVerifyIgnore: []string{
					"data_controls.file_protection.file_download.before_download.%",
					"data_controls.file_protection.file_download.before_download.mfa_required",
				},
			},
		},
	})
}

// A pre-login rule accepts access.mfa_required = false and leaves it out of the GET; the decode restores
// it, so the apply succeeds, the next plan is empty and an import recovers it.
func TestAccAccessAndDataRule_preloginMfaRequiredFalse(t *testing.T) {
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheck(t) },
		ProtoV6ProviderFactories: acctest.ProviderFactories,
		CheckDestroy:             checkDestroy(t),
		Steps: []resource.TestStep{
			{
				Config: configRule(acctest.RandName(), `
  authentication_state = "unauthenticated"
  access = { action = "allow", mfa_required = false }
`),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
			{
				ResourceName:      address,
				ImportState:       true,
				ImportStateVerify: true,
			},
		},
	})
}

// Values the API accepts and then drops in a way no decode can undo are rejected before planning.
func TestAccAccessAndDataRule_planRejectsWhatTheServerDrops(t *testing.T) {
	tests := map[string]struct {
		body    string
		message string
	}{
		"empty webpage frame text": {
			body: `
  access = {
    action        = "allow"
    webpage_frame = { color = "#F01370", text = "" }
  }
`,
			message: `character count must be at least 1`,
		},
		"open in prisma browser without a redirect, with a dialog text": {
			body: `
  access = {
    action = "allow"
    open_in_prisma_browser = {
      redirect_to_prisma_browser = false
      custom_dialog_text         = { title = "Open in Prisma Browser", description = "Use Prisma Browser" }
    }
  }
`,
			message: `Setting with no effect`,
		},
		"open in prisma browser without a redirect, with auto redirect false": {
			body: `
  access = {
    action                 = "allow"
    open_in_prisma_browser = { redirect_to_prisma_browser = false, auto_redirect_to_prisma_browser = false }
  }
`,
			message: `Setting with no effect`,
		},
		"empty description": {
			body: `
  description = ""
  access = { action = "allow" }
`,
			message: `description`,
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
