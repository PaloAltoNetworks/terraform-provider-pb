// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

// Acceptance tests live in the external test package so they can use
// internal/provider/acctest, which imports the provider registry. Keeping them here
// rather than in package accessanddatarule is what avoids an import cycle.
//
// The four standard tests — CRUD, import, drift, disappears — are not a generic
// checklist. Each is a bug this provider has shipped; the comment on each says
// which. They are written out here rather than hidden behind a helper so that
// adapting one is ordinary editing.
//
// They use resource.Test, so the cases run one after another. Switching to
// resource.ParallelTest is a per-resource decision: policy rules cannot, because
// creating them concurrently in one tenant makes the API fail with
// INTERNAL_ERROR: the API fails some concurrent rule creates.
package accessanddatarule_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/knownvalue"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
	"github.com/hashicorp/terraform-plugin-testing/statecheck"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
	"github.com/hashicorp/terraform-plugin-testing/tfjsonpath"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/provider/acctest"
	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/provider/client"
	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/provider/resources/accessanddatarule"
)

const (
	address  = "pb_access_and_data_rule.test"
	typeName = "pb_access_and_data_rule"
)

// CRUD walks the full cycle: create, read, update, read, delete, read.
//
// Only create and update are steps in the ordinary sense. Each read is the
// refresh Terraform runs after an apply, asserted as an empty plan — a resource
// whose Optional+Computed attributes go unknown on every plan never converges
// (the plan settles only via the plan modifier). Delete and the read after it
// are the framework's teardown
// and checkDestroy, which asks the API directly whether the object survived.
func TestAccAccessAndDataRule_CRUD(t *testing.T) {
	name := acctest.RandName()

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheck(t) },
		ProtoV6ProviderFactories: acctest.ProviderFactories,
		CheckDestroy:             checkDestroy(t),
		Steps: []resource.TestStep{
			// create, read.
			{
				Config: configBasic(name),
				ConfigStateChecks: []statecheck.StateCheck{
					check("id", knownvalue.NotNull()),
					check("name", knownvalue.StringExact(name)),
					check("mode", knownvalue.StringExact("active")),
					check("description", knownvalue.StringExact("first")),
					// Never configured; reconstructed from an absent field.
					check("authentication_state", knownvalue.StringExact("authenticated")),
					// Verbatim, not normalised: the provider sends strict_mode.
					check("applications.saas.specific.urls",
						knownvalue.ListExact([]knownvalue.Check{knownvalue.StringExact("*://example.com/*")})),
					check("data_controls.camera.action", knownvalue.StringExact("block")),
					// Unconfigured: the API fills every dimension with "any".
					check("scope", emptyScope()),
					// Never configured. The API returns mfaRequired only when
					// true, and the dry run says so, so the plan and state are null.
					check("data_controls.file_protection.file_download.before_download.mfa_required",
						knownvalue.Null()),
				},
				// PostApplyPostRefresh, not PostApply: the refresh half is what
				// catches a Read reporting the server's value differently from
				// the way the plan expressed it.
				ConfigPlanChecks: resource.ConfigPlanChecks{
					// Unconfigured scope is planned from the dry run.
					PreApply:             []plancheck.PlanCheck{plancheck.ExpectKnownValue(address, tfjsonpath.New("scope"), emptyScope())},
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
			// update, read. An update and not a replacement.
			{
				Config: configUpdated(name),
				ConfigStateChecks: []statecheck.StateCheck{
					check("mode", knownvalue.StringExact("disabled")),
					check("description", knownvalue.StringExact("second")),
					check("applications.saas.specific.urls",
						knownvalue.ListExact([]knownvalue.Check{knownvalue.StringExact("*://updated.example.com/*")})),
					// Dropped from the configuration: PUT is a full replacement,
					// so it must clear rather than linger.
					check("data_controls.camera", knownvalue.Null()),
				},
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply:             []plancheck.PlanCheck{plancheck.ExpectResourceAction(address, plancheck.ResourceActionUpdate), plancheck.ExpectKnownValue(address, tfjsonpath.New("scope"), emptyScope())},
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
		},
	})
}

// Import: whatever the API accepts and never echoes cannot be recovered without
// prior state, so it must be declared rather than quietly diverging (#7). The
// ignore list is declared next to the resource, so the reason lives with the
// code that causes it.
func TestAccAccessAndDataRule_import(t *testing.T) {
	name := acctest.RandName()

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheck(t) },
		ProtoV6ProviderFactories: acctest.ProviderFactories,
		CheckDestroy:             checkDestroy(t),
		Steps: []resource.TestStep{
			{Config: configBasic(name)},
			{
				ResourceName:            address,
				ImportState:             true,
				ImportStateVerify:       true,
				ImportStateVerifyIgnore: accessanddatarule.ImportIgnores(),
			},
		},
	})
}

// Drift mutates the object out of band; the next plan must propose putting it
// back. A Read that folds the response into prior state too generously reports
// no drift at all (#4). The assertion is ExpectResourceAction(Update) rather
// than a non-empty plan: if Read missed the change the plan is empty, and this
// says so.
func TestAccAccessAndDataRule_drift(t *testing.T) {
	name := acctest.RandName()
	var id string

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheck(t) },
		ProtoV6ProviderFactories: acctest.ProviderFactories,
		CheckDestroy:             checkDestroy(t),
		Steps: []resource.TestStep{
			{
				Config: configBasic(name),
				Check:  captureID(&id),
			},
			{
				PreConfig: func() {
					if id == "" {
						t.Fatal("drift: no id captured from the previous step")
					}
					if err := drift(context.Background(), acctest.APIClient(t), id); err != nil {
						t.Fatalf("drift: mutating %s (%s) out of band: %v", typeName, id, err)
					}
				},
				Config: configBasic(name),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply:             []plancheck.PlanCheck{plancheck.ExpectResourceAction(address, plancheck.ResourceActionUpdate)},
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
		},
	})
}

// Disappears deletes the object out of band; the next plan must propose
// recreating it rather than erroring.
func TestAccAccessAndDataRule_disappears(t *testing.T) {
	name := acctest.RandName()

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheck(t) },
		ProtoV6ProviderFactories: acctest.ProviderFactories,
		CheckDestroy:             checkDestroy(t),
		Steps: []resource.TestStep{
			{
				Config: configBasic(name),
				Check:  deleteOutOfBand(t),
				// The object is gone by the time the plan runs, so Terraform
				// proposes recreating it.
				ExpectNonEmptyPlan: true,
			},
		},
	})
}

// emptyScope is a scope with no conditions: every dimension matches anything.
// It is what the API returns when the configuration omits scope, and what a
// pre-login rule is required to have.
func emptyScope() knownvalue.Check {
	anyList := knownvalue.ListExact([]knownvalue.Check{})
	return knownvalue.ObjectExact(map[string]knownvalue.Check{
		"users": knownvalue.ObjectExact(map[string]knownvalue.Check{
			"is_any": knownvalue.Bool(true), "users": anyList, "user_groups": anyList,
		}),
		"device_groups": knownvalue.ObjectExact(map[string]knownvalue.Check{
			"is_any": knownvalue.Bool(true), "device_groups": anyList,
		}),
		"public_ips": knownvalue.ObjectExact(map[string]knownvalue.Check{
			"is_any": knownvalue.Bool(true), "public_ips": anyList,
		}),
		"private_ips": knownvalue.ObjectExact(map[string]knownvalue.Check{
			"is_any": knownvalue.Bool(true), "private_ips": anyList,
		}),
		"locations": knownvalue.ObjectExact(map[string]knownvalue.Check{
			"is_any": knownvalue.Bool(true), "locations": anyList,
		}),
	})
}

// Each action makes a different set of siblings valid. Walking the four asserts
// both that the new subtree arrives and that the previous one clears.
func TestAccAccessAndDataRule_accessActions(t *testing.T) {
	name := acctest.RandName()

	step := func(body string, checks ...statecheck.StateCheck) resource.TestStep {
		return resource.TestStep{
			Config:            configRule(name, body),
			ConfigStateChecks: checks,
			ConfigPlanChecks: resource.ConfigPlanChecks{
				PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
			},
		}
	}

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheck(t) },
		ProtoV6ProviderFactories: acctest.ProviderFactories,
		CheckDestroy:             checkDestroy(t),
		Steps: []resource.TestStep{
			// The MFA pair the other actions cannot carry.
			step(`
  access = {
    action                          = "allow"
    mfa_required                    = true
    authentication_duration_minutes = "60"
  }
`,
				check("access.action", knownvalue.StringExact("allow")),
				check("access.mfa_required", knownvalue.Bool(true)),
				check("access.authentication_duration_minutes", knownvalue.StringExact("60")),
				check("access.custom_dialog_text", knownvalue.Null()),
				check("access.enforce_redirect", knownvalue.Null()),
				check("access.user_prompt", knownvalue.Null()),
			),
			// custom_dialog_text is valid only here.
			step(`
  access = {
    action = "block"
    custom_dialog_text = {
      title         = "Blocked"
      description   = "Not allowed here."
      external_link = { label = "Policy", url = "https://example.com/policy" }
    }
  }
`,
				check("access.action", knownvalue.StringExact("block")),
				check("access.custom_dialog_text.title", knownvalue.StringExact("Blocked")),
				check("access.custom_dialog_text.external_link.url",
					knownvalue.StringExact("https://example.com/policy")),
				check("access.authentication_duration_minutes", knownvalue.Null()),
				check("access.enforce_redirect", knownvalue.Null()),
			),
			// user_prompt is valid only here.
			step(`
  access = {
    action      = "prompt"
    user_prompt = { mode = "warnAndAllow", duration_minutes = "240" }
  }
`,
				check("access.action", knownvalue.StringExact("prompt")),
				check("access.user_prompt.mode", knownvalue.StringExact("warnAndAllow")),
				check("access.user_prompt.duration_minutes", knownvalue.StringExact("240")),
				check("access.custom_dialog_text", knownvalue.Null()),
			),
			// enforce_redirect is required here and rejected elsewhere.
			step(`
  access = {
    action           = "redirect"
    enforce_redirect = { url = "https://example.com/go", auto_redirect = true }
    enforce_redirect_dialog_text = {
      title = "Redirecting"
    }
  }
`,
				check("access.action", knownvalue.StringExact("redirect")),
				check("access.enforce_redirect.url", knownvalue.StringExact("https://example.com/go")),
				check("access.enforce_redirect.auto_redirect", knownvalue.Bool(true)),
				check("access.enforce_redirect_dialog_text.title", knownvalue.StringExact("Redirecting")),
				check("access.user_prompt", knownvalue.Null()),
			),
		},
	})
}

// check asserts a state value. The attribute is dot-separated, so a nested one
// reads as it does in the configuration.
func check(attribute string, want knownvalue.Check) statecheck.StateCheck {
	parts := strings.Split(attribute, ".")
	path := tfjsonpath.New(parts[0])
	for _, part := range parts[1:] {
		path = path.AtMapKey(part)
	}
	return statecheck.ExpectKnownValue(address, path, want)
}

// captureID records the id from state so a later step can reach the object
// directly. The id is not known when the steps are built.
func captureID(into *string) resource.TestCheckFunc {
	return func(s *terraform.State) error {
		rs, ok := s.RootModule().Resources[address]
		if !ok {
			return fmt.Errorf("%s not found in state", address)
		}
		*into = rs.Primary.Attributes["id"]
		return nil
	}
}

func deleteOutOfBand(t *testing.T) resource.TestCheckFunc {
	return func(s *terraform.State) error {
		rs, ok := s.RootModule().Resources[address]
		if !ok {
			return fmt.Errorf("%s not found in state", address)
		}
		id := rs.Primary.Attributes["id"]
		if err := deleteOne(context.Background(), acctest.APIClient(t), id); err != nil {
			return fmt.Errorf("deleting %s (%s) out of band: %w", typeName, id, err)
		}
		return nil
	}
}

// checkDestroy fails if any object of this type survived the test. It runs on
// every case, so a leak fails the suite rather than the next run. The client is
// built lazily: a test that skipped never asks for a token.
func checkDestroy(t *testing.T) resource.TestCheckFunc {
	return func(s *terraform.State) error {
		ctx := context.Background()
		var c *client.Client

		for _, rs := range s.RootModule().Resources {
			if rs.Type != typeName {
				continue
			}
			if c == nil {
				c = acctest.APIClient(t)
			}
			id := rs.Primary.Attributes["id"]
			err := exists(ctx, c, id)
			if errors.Is(err, client.ErrNotFound) {
				continue
			}
			if err != nil {
				return fmt.Errorf("checking %s (%s) was destroyed: %w", typeName, id, err)
			}
			return fmt.Errorf("%s (%s) still exists", typeName, id)
		}
		return nil
	}
}

// Out-of-band operations. They go through the resource's own API client, so a
// broken client fails these too rather than hiding behind a second
// implementation.

func exists(ctx context.Context, c *client.Client, id string) error {
	_, err := accessanddatarule.NewAPI(c).Read(ctx, id)
	return err
}

func deleteOne(ctx context.Context, c *client.Client, id string) error {
	return accessanddatarule.NewAPI(c).Delete(ctx, id)
}

// drift changes the object behind Terraform's back so the next plan has
// something to correct. PUT is a full replacement, so resend the whole body with
// one field altered.
func drift(ctx context.Context, c *client.Client, id string) error {
	api := accessanddatarule.NewAPI(c)
	got, err := api.Read(ctx, id)
	if err != nil {
		return fmt.Errorf("reading before drift: %w", err)
	}
	// PUT is a full replacement, so this resends a minimal valid rule with a
	// different description. Everything the configuration pins moves, and the
	// plan must propose putting all of it back.
	drifted := "drifted out of band"
	_, err = api.Update(ctx, id, accessanddatarule.Body{
		Name:        got.Name,
		Mode:        got.Mode,
		Description: &drifted,
		Applications: accessanddatarule.ApplicationsBody{
			Saas:              &accessanddatarule.SaasBody{AccessMode: "any"},
			Private:           &accessanddatarule.PrivateBody{AccessMode: "none"},
			NonWeb:            &accessanddatarule.NonWebBody{AccessMode: "none"},
			LocalDesktop:      &accessanddatarule.LocalDesktopBody{AccessMode: "none"},
			ApplicationGroups: &accessanddatarule.ApplicationGroupsBody{AccessMode: "none"},
		},
		Access:   accessanddatarule.Access{Action: "allow"},
		Tracking: accessanddatarule.Tracking{LogLevel: "off"},
	})
	return err
}

// The server normalises a url unless strict_mode is true, and a rewritten url
// would never match the configuration again.
func TestAccAccessAndDataRule_applications(t *testing.T) {
	name := acctest.RandName()

	step := func(body string, checks ...statecheck.StateCheck) resource.TestStep {
		return resource.TestStep{
			Config:            configRule(name, body),
			ConfigStateChecks: checks,
			ConfigPlanChecks: resource.ConfigPlanChecks{
				PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
			},
		}
	}

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheck(t) },
		ProtoV6ProviderFactories: acctest.ProviderFactories,
		CheckDestroy:             checkDestroy(t),
		Steps: []resource.TestStep{
			step(`
  applications = {
    saas = {
      access_mode = "specific"
      specific = {
        urls                = ["*://example.com/*", "https://b.test/path/*"]
        web_classifications = ["Abortion"]
      }
    }
    private            = { access_mode = "none" }
    non_web            = { access_mode = "none" }
    local_desktop      = { access_mode = "none" }
    application_groups = { access_mode = "none" }
  }
`,
				check("applications.saas.access_mode", knownvalue.StringExact("specific")),
				check("applications.saas.specific.urls", knownvalue.ListExact([]knownvalue.Check{
					knownvalue.StringExact("*://example.com/*"),
					knownvalue.StringExact("https://b.test/path/*"),
				})),
				check("applications.saas.specific.web_classifications",
					knownvalue.SetExact([]knownvalue.Check{knownvalue.StringExact("Abortion")})),
				check("applications.tenant_conditions", knownvalue.Null()),
			),
			// Back to any: the specific selection must clear, not linger.
			step(`
  applications = {
    saas               = { access_mode = "any" }
    private            = { access_mode = "none" }
    non_web            = { access_mode = "none" }
    local_desktop      = { access_mode = "none" }
    application_groups = { access_mode = "none" }
  }
`,
				check("applications.saas.access_mode", knownvalue.StringExact("any")),
				check("applications.saas.specific", knownvalue.Null()),
			),
			// Providers left out must stay null, not empty objects.
			step(`
  applications = {
    saas               = { access_mode = "any" }
    private            = { access_mode = "none" }
    non_web            = { access_mode = "none" }
    local_desktop      = { access_mode = "none" }
    application_groups = { access_mode = "none" }
    tenant_conditions = {
      google = { domains = ["corp.example"] }
      aws    = { account_ids = ["123456789012"], regions = ["us-east-1"] }
    }
  }
`,
				check("applications.tenant_conditions.google.domains",
					knownvalue.ListExact([]knownvalue.Check{knownvalue.StringExact("corp.example")})),
				check("applications.tenant_conditions.aws.regions",
					knownvalue.ListExact([]knownvalue.Check{knownvalue.StringExact("us-east-1")})),
				check("applications.tenant_conditions.slack", knownvalue.Null()),
				check("applications.tenant_conditions.github", knownvalue.Null()),
			),
		},
	})
}

// The field set per log level is not additive: should_log_query_params comes
// back at "on" and is dropped at "enhanced", which assigns an evidence_type.
func TestAccAccessAndDataRule_tracking(t *testing.T) {
	name := acctest.RandName()

	step := func(body string, checks ...statecheck.StateCheck) resource.TestStep {
		return resource.TestStep{
			Config:            configRule(name, body),
			ConfigStateChecks: checks,
			ConfigPlanChecks: resource.ConfigPlanChecks{
				PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
			},
		}
	}

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheck(t) },
		ProtoV6ProviderFactories: acctest.ProviderFactories,
		CheckDestroy:             checkDestroy(t),
		Steps: []resource.TestStep{
			// off: the API rejects session recording at this level.
			step("\n  tracking = { log_level = \"off\" }\n",
				check("tracking.log_level", knownvalue.StringExact("off")),
				check("tracking.should_log_query_params", knownvalue.Null()),
				check("tracking.evidence_type", knownvalue.Null()),
			),
			step("\n  tracking = { log_level = \"anonymized\", session_recording = true }\n",
				check("tracking.log_level", knownvalue.StringExact("anonymized")),
				check("tracking.session_recording", knownvalue.Bool(true)),
				check("tracking.should_log_query_params", knownvalue.Null()),
			),
			// should_log_query_params is accepted at this level only.
			step("\n  tracking = { log_level = \"on\", should_log_query_params = true }\n",
				check("tracking.log_level", knownvalue.StringExact("on")),
				check("tracking.should_log_query_params", knownvalue.Bool(true)),
				check("tracking.evidence_type", knownvalue.Null()),
			),
			// enhanced drops should_log_query_params and assigns evidence_type.
			step("\n  tracking = { log_level = \"enhanced\" }\n",
				check("tracking.log_level", knownvalue.StringExact("enhanced")),
				check("tracking.evidence_type", knownvalue.StringExact("eventRecording")),
				check("tracking.should_log_query_params", knownvalue.Null()),
			),
		},
	})
}

// The update drops controls, which is the only way to test that PUT's full
// replacement clears them.
func TestAccAccessAndDataRule_dataControls(t *testing.T) {
	name := acctest.RandName()

	step := func(body string, checks ...statecheck.StateCheck) resource.TestStep {
		return resource.TestStep{
			Config:            configRule(name, body),
			ConfigStateChecks: checks,
			ConfigPlanChecks: resource.ConfigPlanChecks{
				PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
			},
		}
	}

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheck(t) },
		ProtoV6ProviderFactories: acctest.ProviderFactories,
		CheckDestroy:             checkDestroy(t),
		Steps: []resource.TestStep{
			step(`
  data_controls = {
    camera     = { action = "block" }
    microphone = { action = "allow" }
    clipboard = {
      data_in = { active = true, action = "block", exclude_omnibox = true }
    }
    webpage_watermarking = {
      action   = "enable"
      settings = { opacity_percentage = 40, density_level = "high" }
    }
    web_user_interaction = {
      action    = "enable"
      selectors = [{ name = "hide-banner", selector = ".banner" }]
    }
    file_protection = {
      file_download = {
        action           = "block"
        file_type_filter = { operator = "in", predefined_types = ["archives"] }
        file_size_limit  = { operator = "greaterThan", value = 10, unit = "MB" }
      }
    }
  }
`,
				check("data_controls.camera.action", knownvalue.StringExact("block")),
				check("data_controls.microphone.action", knownvalue.StringExact("allow")),
				check("data_controls.clipboard.data_in.active", knownvalue.Bool(true)),
				check("data_controls.clipboard.data_in.exclude_omnibox", knownvalue.Bool(true)),
				check("data_controls.clipboard.data_out", knownvalue.Null()),
				// The rest are server defaults.
				check("data_controls.webpage_watermarking.settings.opacity_percentage", knownvalue.Int64Exact(40)),
				check("data_controls.webpage_watermarking.settings.density_level", knownvalue.StringExact("high")),
				check("data_controls.webpage_watermarking.settings.logo_color", knownvalue.StringExact("white")),
				check("data_controls.web_user_interaction.selectors", knownvalue.ListExact([]knownvalue.Check{
					knownvalue.ObjectExact(map[string]knownvalue.Check{
						"name":     knownvalue.StringExact("hide-banner"),
						"selector": knownvalue.StringExact(".banner"),
						"action":   knownvalue.Null(),
					}),
				})),
				check("data_controls.file_protection.file_download.file_size_limit.value", knownvalue.Int64Exact(10)),
				check("data_controls.file_protection.file_download.file_size_limit.unit", knownvalue.StringExact("MB")),
				check("data_controls.file_protection.file_upload", knownvalue.Null()),
			),
			step(`
  data_controls = {
    microphone = { action = "allow" }
    file_protection = {
      file_download = {
        action          = "allow"
        before_download = { user_prompt = { mode = "adminApproval", duration_minutes = "240" } }
      }
    }
  }
`,
				check("data_controls.camera", knownvalue.Null()),
				check("data_controls.clipboard", knownvalue.Null()),
				check("data_controls.webpage_watermarking", knownvalue.Null()),
				check("data_controls.file_protection.file_download.file_type_filter", knownvalue.Null()),
				check("data_controls.file_protection.file_download.file_size_limit", knownvalue.Null()),
				// Never configured: absent from the dry run and the read alike.
				check("data_controls.file_protection.file_download.before_download.mfa_required",
					knownvalue.Null()),
				check("data_controls.file_protection.file_download.before_download.user_prompt.mode",
					knownvalue.StringExact("adminApproval")),
			),
		},
	})
}

// dlp has no acceptance test: it needs an Enterprise DLP profile that exists in the tenant.

// openai and per-app domains, then openai dropped and a second app added.
func TestAccAccessAndDataRule_tenantConditions(t *testing.T) {
	name := acctest.RandName()

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheck(t) },
		ProtoV6ProviderFactories: acctest.ProviderFactories,
		CheckDestroy:             checkDestroy(t),
		Steps: []resource.TestStep{
			{
				Config: configRule(name, `
  applications = {
    saas               = { access_mode = "any" }
    private            = { access_mode = "none" }
    non_web            = { access_mode = "none" }
    local_desktop      = { access_mode = "none" }
    application_groups = { access_mode = "none" }
    tenant_conditions = {
      openai = { plan_types = ["team"], structures = ["workspace"] }
      apps   = { zoom = { domains = ["corp.example"] } }
    }
  }
`),
				ConfigStateChecks: []statecheck.StateCheck{
					check("applications.tenant_conditions.openai.plan_types",
						knownvalue.ListExact([]knownvalue.Check{knownvalue.StringExact("team")})),
					check("applications.tenant_conditions.openai.structures",
						knownvalue.ListExact([]knownvalue.Check{knownvalue.StringExact("workspace")})),
					check("applications.tenant_conditions.apps", knownvalue.MapExact(map[string]knownvalue.Check{
						"zoom": knownvalue.ObjectExact(map[string]knownvalue.Check{
							"domains": knownvalue.ListExact([]knownvalue.Check{knownvalue.StringExact("corp.example")}),
						}),
					})),
				},
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
			{
				Config: configRule(name, `
  applications = {
    saas               = { access_mode = "any" }
    private            = { access_mode = "none" }
    non_web            = { access_mode = "none" }
    local_desktop      = { access_mode = "none" }
    application_groups = { access_mode = "none" }
    tenant_conditions = {
      apps = {
        zoom    = { domains = ["corp.example", "eu.corp.example"] }
        panopto = { domains = ["corp.example"] }
      }
    }
  }
`),
				ConfigStateChecks: []statecheck.StateCheck{
					check("applications.tenant_conditions.openai", knownvalue.Null()),
					check("applications.tenant_conditions.apps", knownvalue.MapSizeExact(2)),
				},
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
			{
				ResourceName:      "pb_access_and_data_rule.test",
				ImportState:       true,
				ImportStateVerify: true,
			},
		},
	})
}

// A custom header, then mode default, which drops the name and value.
func TestAccAccessAndDataRule_customHttpHeader(t *testing.T) {
	name := acctest.RandName()

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheck(t) },
		ProtoV6ProviderFactories: acctest.ProviderFactories,
		CheckDestroy:             checkDestroy(t),
		Steps: []resource.TestStep{
			{
				Config: configRule(name, `
  data_controls = {
    custom_http_header = { mode = "custom", custom_header_name = "X-Corp", custom_header_value = "one" }
  }
`),
				ConfigStateChecks: []statecheck.StateCheck{
					check("data_controls.custom_http_header.custom_header_name", knownvalue.StringExact("X-Corp")),
					check("data_controls.custom_http_header.custom_header_value", knownvalue.StringExact("one")),
				},
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
			{
				Config: configRule(name, `
  data_controls = {
    custom_http_header = { mode = "default" }
  }
`),
				ConfigStateChecks: []statecheck.StateCheck{
					check("data_controls.custom_http_header.mode", knownvalue.StringExact("default")),
					check("data_controls.custom_http_header.custom_header_name", knownvalue.Null()),
				},
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
			{
				ResourceName:      "pb_access_and_data_rule.test",
				ImportState:       true,
				ImportStateVerify: true,
			},
		},
	})
}

func TestAccAccessAndDataRule_userAgent(t *testing.T) {
	name := acctest.RandName()

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheck(t) },
		ProtoV6ProviderFactories: acctest.ProviderFactories,
		CheckDestroy:             checkDestroy(t),
		Steps: []resource.TestStep{
			{
				Config: configRule(name, `
  data_controls = {
    user_agent = { mode = "custom", additional_component = "Corp/1.0" }
  }
`),
				ConfigStateChecks: []statecheck.StateCheck{
					check("data_controls.user_agent.additional_component", knownvalue.StringExact("Corp/1.0")),
				},
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
			{
				Config: configRule(name, `
  data_controls = {
    user_agent = { mode = "custom", additional_component = "Corp/2.0" }
  }
`),
				ConfigStateChecks: []statecheck.StateCheck{
					check("data_controls.user_agent.additional_component", knownvalue.StringExact("Corp/2.0")),
				},
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
			{
				ResourceName:      "pb_access_and_data_rule.test",
				ImportState:       true,
				ImportStateVerify: true,
			},
		},
	})
}

// A selector with an action, then web_user_interaction removed.
func TestAccAccessAndDataRule_webUserInteractionSelectorAction(t *testing.T) {
	name := acctest.RandName()

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheck(t) },
		ProtoV6ProviderFactories: acctest.ProviderFactories,
		CheckDestroy:             checkDestroy(t),
		Steps: []resource.TestStep{
			{
				Config: configRule(name, `
  data_controls = {
    web_user_interaction = {
      action    = "enable"
      selectors = [{ name = "pay", selector = "#pay", action = "mask" }]
    }
  }
`),
				ConfigStateChecks: []statecheck.StateCheck{
					check("data_controls.web_user_interaction.selectors", knownvalue.ListExact([]knownvalue.Check{
						knownvalue.ObjectExact(map[string]knownvalue.Check{
							"name":     knownvalue.StringExact("pay"),
							"selector": knownvalue.StringExact("#pay"),
							"action":   knownvalue.StringExact("mask"),
						}),
					})),
				},
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
			{
				Config: configRule(name, `
  data_controls = {
    camera = { action = "block" }
  }
`),
				ConfigStateChecks: []statecheck.StateCheck{
					check("data_controls.web_user_interaction", knownvalue.Null()),
				},
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
			{
				ResourceName:      "pb_access_and_data_rule.test",
				ImportState:       true,
				ImportStateVerify: true,
			},
		},
	})
}

func TestAccAccessAndDataRule_redirectMode(t *testing.T) {
	name := acctest.RandName()

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheck(t) },
		ProtoV6ProviderFactories: acctest.ProviderFactories,
		CheckDestroy:             checkDestroy(t),
		Steps: []resource.TestStep{
			{
				Config: configRule(name, `
  access = {
    action                       = "redirect"
    enforce_redirect             = { url = "https://example.com/go", redirect_mode = "notifyAndRedirect" }
    enforce_redirect_dialog_text = { title = "Redirecting" }
  }
`),
				ConfigStateChecks: []statecheck.StateCheck{
					check("access.enforce_redirect.redirect_mode", knownvalue.StringExact("notifyAndRedirect")),
					// The server returns the matching auto_redirect alongside redirect_mode.
					check("access.enforce_redirect.auto_redirect", knownvalue.Bool(true)),
				},
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
			{
				Config: configRule(name, `
  access = {
    action                       = "redirect"
    enforce_redirect             = { url = "https://example.com/go", redirect_mode = "askUserToConfirm" }
    enforce_redirect_dialog_text = { title = "Redirecting" }
  }
`),
				ConfigStateChecks: []statecheck.StateCheck{
					check("access.enforce_redirect.redirect_mode", knownvalue.StringExact("askUserToConfirm")),
					check("access.enforce_redirect.auto_redirect", knownvalue.Bool(false)),
				},
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
			{
				ResourceName:      "pb_access_and_data_rule.test",
				ImportState:       true,
				ImportStateVerify: true,
			},
		},
	})
}

// clipboard_protection set, then removed with live_page_scanning kept.
func TestAccAccessAndDataRule_clipboardProtection(t *testing.T) {
	name := acctest.RandName()

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheck(t) },
		ProtoV6ProviderFactories: acctest.ProviderFactories,
		CheckDestroy:             checkDestroy(t),
		Steps: []resource.TestStep{
			{
				Config: configRule(name, `
  data_controls = {
    live_page_scanning = { action = "enable", clipboard_protection = { active = false } }
  }
`),
				ConfigStateChecks: []statecheck.StateCheck{
					check("data_controls.live_page_scanning.clipboard_protection.active", knownvalue.Bool(false)),
				},
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
			{
				Config: configRule(name, `
  data_controls = {
    live_page_scanning = { action = "enable" }
  }
`),
				ConfigStateChecks: []statecheck.StateCheck{
					check("data_controls.live_page_scanning.clipboard_protection", knownvalue.Null()),
				},
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
			{
				ResourceName:      "pb_access_and_data_rule.test",
				ImportState:       true,
				ImportStateVerify: true,
			},
		},
	})
}

func TestAccAccessAndDataRule_promptInjectionProtection(t *testing.T) {
	name := acctest.RandName()

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheck(t) },
		ProtoV6ProviderFactories: acctest.ProviderFactories,
		CheckDestroy:             checkDestroy(t),
		Steps: []resource.TestStep{
			{
				Config: configRule(name, `
  data_controls = {
    prompt_injection_protection = {
      action                = "enable"
      security_profile_name = "tf-acc-test-profile"
      block_on_scan_error   = true
      custom_dialog_text = {
        title         = "Blocked"
        description   = "Content was blocked"
        external_link = { label = "More", url = "https://example.com/help" }
      }
    }
  }
`),
				ConfigStateChecks: []statecheck.StateCheck{
					check("data_controls.prompt_injection_protection.security_profile_name",
						knownvalue.StringExact("tf-acc-test-profile")),
					check("data_controls.prompt_injection_protection.block_on_scan_error", knownvalue.Bool(true)),
					check("data_controls.prompt_injection_protection.custom_dialog_text.description",
						knownvalue.StringExact("Content was blocked")),
					check("data_controls.prompt_injection_protection.custom_dialog_text.external_link.label",
						knownvalue.StringExact("More")),
				},
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
			{
				// custom_dialog_text, and then only its description and external_link, removed.
				Config: configRule(name, `
  data_controls = {
    prompt_injection_protection = {
      action                = "enable"
      security_profile_name = "tf-acc-test-profile"
      custom_dialog_text    = { title = "Blocked" }
    }
  }
`),
				ConfigStateChecks: []statecheck.StateCheck{
					check("data_controls.prompt_injection_protection.custom_dialog_text.title",
						knownvalue.StringExact("Blocked")),
					check("data_controls.prompt_injection_protection.custom_dialog_text.description", knownvalue.Null()),
					check("data_controls.prompt_injection_protection.custom_dialog_text.external_link", knownvalue.Null()),
				},
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
			{
				Config: configRule(name, `
  data_controls = {
    prompt_injection_protection = {
      action                = "enable"
      security_profile_name = "tf-acc-test-profile"
    }
  }
`),
				ConfigStateChecks: []statecheck.StateCheck{
					check("data_controls.prompt_injection_protection.custom_dialog_text", knownvalue.Null()),
				},
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
			{
				// A disabled control needs no profile.
				Config: configRule(name, `
  data_controls = {
    prompt_injection_protection = { action = "disable" }
  }
`),
				ConfigStateChecks: []statecheck.StateCheck{
					check("data_controls.prompt_injection_protection.security_profile_name", knownvalue.Null()),
				},
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
			{
				Config: configRule(name, `
  data_controls = {
    live_page_scanning = { action = "enable" }
  }
`),
				ConfigStateChecks: []statecheck.StateCheck{
					check("data_controls.prompt_injection_protection", knownvalue.Null()),
				},
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
			{
				ResourceName:      "pb_access_and_data_rule.test",
				ImportState:       true,
				ImportStateVerify: true,
			},
		},
	})
}

// A MIP label filter on download, then moved to upload.
func TestAccAccessAndDataRule_fileMipLabelFilter(t *testing.T) {
	name := acctest.RandName()

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheck(t) },
		ProtoV6ProviderFactories: acctest.ProviderFactories,
		CheckDestroy:             checkDestroy(t),
		Steps: []resource.TestStep{
			{
				Config: configRule(name, `
  data_controls = {
    file_protection = {
      file_download = {
        action                = "block"
        file_mip_label_filter = { operator = "in", labels = ["Confidential", "Legal"] }
      }
    }
  }
`),
				ConfigStateChecks: []statecheck.StateCheck{
					check("data_controls.file_protection.file_download.file_mip_label_filter.labels",
						knownvalue.ListExact([]knownvalue.Check{
							knownvalue.StringExact("Confidential"),
							knownvalue.StringExact("Legal"),
						})),
				},
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
			{
				Config: configRule(name, `
  data_controls = {
    file_protection = {
      file_upload = {
        action                = "block"
        file_mip_label_filter = { operator = "notIn", labels = ["Public"] }
      }
    }
  }
`),
				ConfigStateChecks: []statecheck.StateCheck{
					check("data_controls.file_protection.file_download", knownvalue.Null()),
					check("data_controls.file_protection.file_upload.file_mip_label_filter.operator",
						knownvalue.StringExact("notIn")),
				},
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
			{
				Config: configRule(name, `
  data_controls = {
    file_protection = {
      file_upload = {
        action                = "block"
        file_sha256filter     = { operator = "in", hashes = ["e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"] }
        file_mip_label_filter = { operator = "in", labels = ["Public"] }
      }
      file_download = {
        action                = "block"
        file_sha256filter     = { operator = "in", hashes = ["e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"] }
        file_mip_label_filter = { operator = "in", labels = ["Public"] }
      }
    }
  }
`),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
			{
				// The MIP filter removed from both directions, the parents and another filter kept.
				Config: configRule(name, `
  data_controls = {
    file_protection = {
      file_upload = {
        action            = "block"
        file_sha256filter = { operator = "in", hashes = ["e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"] }
      }
      file_download = {
        action            = "block"
        file_sha256filter = { operator = "in", hashes = ["e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"] }
      }
    }
  }
`),
				ConfigStateChecks: []statecheck.StateCheck{
					check("data_controls.file_protection.file_upload.file_mip_label_filter", knownvalue.Null()),
					check("data_controls.file_protection.file_download.file_mip_label_filter", knownvalue.Null()),
				},
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
			{
				ResourceName:      "pb_access_and_data_rule.test",
				ImportState:       true,
				ImportStateVerify: true,
			},
		},
	})
}

// Every optional file_download field set, then removed one by one with the block kept; then file_upload removed.
func TestAccAccessAndDataRule_fileDownloadAndUpload(t *testing.T) {
	name := acctest.RandName()

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheck(t) },
		ProtoV6ProviderFactories: acctest.ProviderFactories,
		CheckDestroy:             checkDestroy(t),
		Steps: []resource.TestStep{
			{
				Config: configRule(name, `
  data_controls = {
    file_protection = {
      file_download = {
        action            = "block"
        file_type_filter  = { operator = "in", predefined_types = ["archives"] }
        file_size_limit   = { operator = "greaterThan", value = 10, unit = "MB" }
        file_sha256filter = { operator = "in", hashes = ["e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"] }
        custom_dialog_text = {
          title         = "Blocked"
          description   = "Download blocked"
          external_link = { label = "More", url = "https://example.com/help" }
        }
      }
      file_upload = {
        action = "block"
        custom_dialog_text = {
          title         = "Blocked"
          description   = "Upload blocked"
          external_link = { label = "More", url = "https://example.com/help" }
        }
      }
    }
  }
`),
				ConfigStateChecks: []statecheck.StateCheck{
					check("data_controls.file_protection.file_download.file_type_filter.operator", knownvalue.StringExact("in")),
					check("data_controls.file_protection.file_download.file_size_limit.value", knownvalue.Int64Exact(10)),
					check("data_controls.file_protection.file_download.custom_dialog_text.description",
						knownvalue.StringExact("Download blocked")),
					check("data_controls.file_protection.file_upload.custom_dialog_text.description",
						knownvalue.StringExact("Upload blocked")),
				},
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
			{
				// Two filters and the dialog's description and external_link removed, file_upload kept with only a title.
				Config: configRule(name, `
  data_controls = {
    file_protection = {
      file_download = {
        action             = "block"
        file_sha256filter  = { operator = "in", hashes = ["e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"] }
        custom_dialog_text = { title = "Blocked" }
      }
      file_upload = {
        action             = "block"
        custom_dialog_text = { title = "Blocked" }
      }
    }
  }
`),
				ConfigStateChecks: []statecheck.StateCheck{
					check("data_controls.file_protection.file_download.file_type_filter", knownvalue.Null()),
					check("data_controls.file_protection.file_download.file_size_limit", knownvalue.Null()),
					check("data_controls.file_protection.file_download.custom_dialog_text.description", knownvalue.Null()),
					check("data_controls.file_protection.file_download.custom_dialog_text.external_link", knownvalue.Null()),
					check("data_controls.file_protection.file_upload.custom_dialog_text.description", knownvalue.Null()),
					check("data_controls.file_protection.file_upload.custom_dialog_text.external_link", knownvalue.Null()),
				},
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
			{
				// The dialog and the last filter removed, then file_upload as a whole.
				Config: configRule(name, `
  data_controls = {
    file_protection = {
      file_download = { action = "allow" }
    }
  }
`),
				ConfigStateChecks: []statecheck.StateCheck{
					check("data_controls.file_protection.file_download.file_sha256filter", knownvalue.Null()),
					check("data_controls.file_protection.file_download.custom_dialog_text", knownvalue.Null()),
					check("data_controls.file_protection.file_upload", knownvalue.Null()),
				},
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
			{
				ResourceName:      "pb_access_and_data_rule.test",
				ImportState:       true,
				ImportStateVerify: true,
			},
		},
	})
}

// All four controls; the update drops three.
func TestAccAccessAndDataRule_loginControls(t *testing.T) {
	name := acctest.RandName()

	step := func(body string, checks ...statecheck.StateCheck) resource.TestStep {
		return resource.TestStep{
			Config:            configRule(name, body),
			ConfigStateChecks: checks,
			ConfigPlanChecks: resource.ConfigPlanChecks{
				PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
			},
		}
	}

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheck(t) },
		ProtoV6ProviderFactories: acctest.ProviderFactories,
		CheckDestroy:             checkDestroy(t),
		Steps: []resource.TestStep{
			step(`
  login_controls = {
    form_login = {
      action             = "blockSpecificDomains"
      domains            = ["@corp.example"]
      mfa_required       = true
      account_protection = false
      custom_dialog_text = {
        title         = "No form login"
        external_link = { label = "Why", url = "https://example.com/why" }
      }
    }
    passkey_login = { action = "allow", mfa_required = false }
    idp_login = {
      action      = "allowSpecific"
      providers   = ["okta.com"]
      user_prompt = { mode = "adminApproval", duration_minutes = "240" }
    }
    social_login = {
      action                 = "blockSpecific"
      providers              = ["google"]
      google_allowed_domains = ["@corp.example"]
    }
  }
`,
				// domains must be @-prefixed; the API rejects a bare host.
				check("login_controls.form_login.domains",
					knownvalue.ListExact([]knownvalue.Check{knownvalue.StringExact("@corp.example")})),
				check("login_controls.form_login.mfa_required", knownvalue.Bool(true)),
				check("login_controls.form_login.custom_dialog_text.external_link.label",
					knownvalue.StringExact("Why")),
				check("login_controls.passkey_login.action", knownvalue.StringExact("allow")),
				check("login_controls.idp_login.user_prompt.mode", knownvalue.StringExact("adminApproval")),
				// Like form_login domains, these must be @-prefixed.
				check("login_controls.social_login.google_allowed_domains",
					knownvalue.ListExact([]knownvalue.Check{knownvalue.StringExact("@corp.example")})),
			),
			step(`
  login_controls = {
    passkey_login = { action = "allow" }
  }
`,
				check("login_controls.form_login", knownvalue.Null()),
				check("login_controls.idp_login", knownvalue.Null()),
				check("login_controls.social_login", knownvalue.Null()),
				check("login_controls.passkey_login.action", knownvalue.StringExact("allow")),
			),
		},
	})
}

// An unconfigured dimension reads back as "any".
func TestAccAccessAndDataRule_scope(t *testing.T) {
	name := acctest.RandName()

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheck(t) },
		ProtoV6ProviderFactories: acctest.ProviderFactories,
		CheckDestroy:             checkDestroy(t),
		Steps: []resource.TestStep{
			{
				Config: configRule(name, `
  scope = {
    private_ips = { private_ips = ["10.0.0.0/8"] }
    public_ips  = { public_ips = ["203.0.113.0/24"] }
  }
`),
				ConfigStateChecks: []statecheck.StateCheck{
					check("scope.private_ips.private_ips",
						knownvalue.ListExact([]knownvalue.Check{knownvalue.StringExact("10.0.0.0/8")})),
					check("scope.public_ips.public_ips",
						knownvalue.ListExact([]knownvalue.Check{knownvalue.StringExact("203.0.113.0/24")})),
					check("scope.users.is_any", knownvalue.Bool(true)),
					check("scope.device_groups.is_any", knownvalue.Bool(true)),
					check("scope.locations.is_any", knownvalue.Bool(true)),
				},
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
		},
	})
}

// The API reports authentication_state only for pre-login rules, so a standard
// rule has it reconstructed and this one has it echoed.
func TestAccAccessAndDataRule_preLogin(t *testing.T) {
	name := acctest.RandName()

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheck(t) },
		ProtoV6ProviderFactories: acctest.ProviderFactories,
		CheckDestroy:             checkDestroy(t),
		Steps: []resource.TestStep{
			{
				// Constraints are strict: no scope, no controls, log level off.
				Config: configRule(name, `
  authentication_state = "unauthenticated"
`),
				ConfigStateChecks: []statecheck.StateCheck{
					check("authentication_state", knownvalue.StringExact("unauthenticated")),
					check("scope", emptyScope()),
				},
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
			// Switching back: the API stops reporting it.
			{
				Config: configRule(name, `
  authentication_state = "authenticated"
`),
				ConfigStateChecks: []statecheck.StateCheck{
					check("authentication_state", knownvalue.StringExact("authenticated")),
				},
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply:             []plancheck.PlanCheck{plancheck.ExpectResourceAction(address, plancheck.ResourceActionUpdate)},
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
		},
	})
}

// A rule needs applications, access and tracking whatever a test is about.
const (
	defaultApplications = `
  applications = {
    saas               = { access_mode = "any" }
    private            = { access_mode = "none" }
    non_web            = { access_mode = "none" }
    local_desktop      = { access_mode = "none" }
    application_groups = { access_mode = "none" }
  }
`
	defaultAccess   = "\n  access = { action = \"allow\" }\n"
	defaultTracking = "\n  tracking = { log_level = \"off\" }\n"
)

// configRule fills in whichever required blocks a test left out, so each test
// writes only its own subtree.
func configRule(name string, blocks ...string) string {
	body := strings.Join(blocks, "")
	for _, required := range []struct{ attribute, block string }{
		{"applications", defaultApplications},
		{"access", defaultAccess},
		{"tracking", defaultTracking},
	} {
		if !strings.Contains(body, required.attribute+" =") {
			body += required.block
		}
	}

	return fmt.Sprintf(`
resource "pb_access_and_data_rule" "test" {
  name = %[1]q
  mode = "active"
%[2]s}
`, name, body)
}

// configBasic exercises the three attributes whose round-trip had to be fixed:
// authentication_state, before_download.mfa_required and the url.
func configBasic(name string) string {
	return fmt.Sprintf(`
resource "pb_access_and_data_rule" "test" {
  name        = %[1]q
  mode        = "active"
  description = "first"

  applications = {
    saas = {
      access_mode = "specific"
      specific    = { urls = ["*://example.com/*"] }
    }
    private            = { access_mode = "none" }
    non_web            = { access_mode = "none" }
    local_desktop      = { access_mode = "none" }
    application_groups = { access_mode = "none" }
  }

  access   = { action = "allow" }
  tracking = { log_level = "off" }

  data_controls = {
    camera = { action = "block" }
    file_protection = {
      file_download = {
        action          = "allow"
        before_download = { user_prompt = { mode = "adminApproval", duration_minutes = "240" } }
      }
    }
  }
}
`, name)
}

// configUpdated changes every mutable attribute of configBasic in place, and
// drops camera: PUT is a full replacement, so removal must clear it.
func configUpdated(name string) string {
	return fmt.Sprintf(`
resource "pb_access_and_data_rule" "test" {
  name        = %[1]q
  mode        = "disabled"
  description = "second"

  applications = {
    saas = {
      access_mode = "specific"
      specific    = { urls = ["*://updated.example.com/*"] }
    }
    private            = { access_mode = "none" }
    non_web            = { access_mode = "none" }
    local_desktop      = { access_mode = "none" }
    application_groups = { access_mode = "none" }
  }

  access   = { action = "allow" }
  tracking = { log_level = "off" }

  data_controls = {
    file_protection = {
      file_download = {
        action          = "allow"
        before_download = { user_prompt = { mode = "adminApproval", duration_minutes = "240" } }
      }
    }
  }
}
`, name)
}

func TestAccAccessAndDataRule_addedFieldsSurviveUpdate(t *testing.T) {
	name := acctest.RandName()

	body := func(description string) string {
		return fmt.Sprintf(`
  description = %q
  data_controls = {
    web_user_interaction = {
      action    = "enable"
      selectors = [{ name = "mask-card", selector = ".card", action = "mask" }]
    }
    live_page_scanning = {
      action               = "enable"
      clipboard_protection = { active = false }
    }
  }
`, description)
	}

	fields := []statecheck.StateCheck{
		check("data_controls.web_user_interaction.selectors", knownvalue.ListExact([]knownvalue.Check{
			knownvalue.ObjectExact(map[string]knownvalue.Check{
				"name":     knownvalue.StringExact("mask-card"),
				"selector": knownvalue.StringExact(".card"),
				"action":   knownvalue.StringExact("mask"),
			}),
		})),
		check("data_controls.live_page_scanning.clipboard_protection.active", knownvalue.Bool(false)),
	}

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheck(t) },
		ProtoV6ProviderFactories: acctest.ProviderFactories,
		CheckDestroy:             checkDestroy(t),
		Steps: []resource.TestStep{
			{
				Config:            configRule(name, body("first")),
				ConfigStateChecks: fields,
			},
			{
				ResourceName:            address,
				ImportState:             true,
				ImportStateVerify:       true,
				ImportStateVerifyIgnore: accessanddatarule.ImportIgnores(),
			},
			{
				Config:            configRule(name, body("second")),
				ConfigStateChecks: append([]statecheck.StateCheck{check("description", knownvalue.StringExact("second"))}, fields...),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
		},
	})
}
