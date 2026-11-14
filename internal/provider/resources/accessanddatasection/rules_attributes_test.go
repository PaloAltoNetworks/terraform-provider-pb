// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package accessanddatasection_test

import (
	"fmt"
	"regexp"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/knownvalue"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
	"github.com/hashicorp/terraform-plugin-testing/statecheck"
	"github.com/hashicorp/terraform-plugin-testing/tfjsonpath"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/provider/acctest"
)

// What the rule resource's acceptance tests covered, carried over to a rule written inside a section: the
// attributes a rule can have, and what its plan shows. They are the rule resource's tests with one change:
// the rule is the only one in a section, and what they check is its content in `placements`.

// rulePath is the path of an attribute of the rule in the state and the plan: its content under `placements`.
func rulePath(attribute string) tfjsonpath.Path {
	path := tfjsonpath.New("placements").AtMapKey("rule").AtMapKey("content")
	for _, step := range strings.Split(attribute, ".") {
		path = path.AtMapKey(step)
	}
	return path
}

// ruleID is the path of the rule's id.
func ruleID() tfjsonpath.Path {
	return tfjsonpath.New("placements").AtMapKey("rule").AtMapKey("item_id")
}

func ruleCheck(attribute string, want knownvalue.Check) statecheck.StateCheck {
	if attribute == "id" {
		return statecheck.ExpectKnownValue(address, ruleID(), want)
	}
	return statecheck.ExpectKnownValue(address, rulePath(attribute), want)
}

// inSection writes the body of a rule as the only rule of a section.
func inSection(name, ruleBody string) string {
	return providerBlock + fmt.Sprintf(`
resource "pb_access_and_data_section" "test" {
  name  = "%[1]s-section"
  rules = [{
    tf_name  = "rule"
    position = 10
%[2]s  }]
}
`, name, ruleBody)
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

// ruleConfig fills in whichever required blocks a test left out, so each test
// writes only its own subtree.
func ruleConfig(name string, blocks ...string) string {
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

	return inSection(name, fmt.Sprintf("  name = %q\n  mode = \"active\"\n%s", name, body))
}

// ruleConfigBasic exercises the three attributes whose round-trip had to be fixed:
// authentication_state, before_download.mfa_required and the url.
func ruleConfigBasic(name string) string {
	return providerBlock + fmt.Sprintf(`
resource "pb_access_and_data_section" "test" {
  name  = "%[1]s-section"
  rules = [{
    tf_name  = "rule"
    position = 10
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
  }]
}
`, name)
}

// ruleConfigUpdated changes every mutable attribute of ruleConfigBasic in place, and
// drops camera: PUT is a full replacement, so removal must clear it.
func ruleConfigUpdated(name string) string {
	return providerBlock + fmt.Sprintf(`
resource "pb_access_and_data_section" "test" {
  name  = "%[1]s-section"
  rules = [{
    tf_name  = "rule"
    position = 10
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
  }]
}
`, name)
}

// CRUD walks the full cycle: create, read, update, read, delete, read.
//
// Only create and update are steps in the ordinary sense. Each read is the
// refresh Terraform runs after an apply, asserted as an empty plan — a resource
// whose Optional+Computed attributes go unknown on every plan never converges
// (the plan settles only via the plan modifier). Delete and the read after it
// are the framework's teardown
// and checkDestroy, which asks the API directly whether the object survived.
func TestAccAccessAndDataSectionRule_CRUD(t *testing.T) {
	name := acctest.RandName()

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheck(t) },
		ProtoV6ProviderFactories: acctest.ProviderFactories,
		CheckDestroy:             checkDestroy(t),
		Steps: []resource.TestStep{
			// create, read.
			{
				Config: ruleConfigBasic(name),
				ConfigStateChecks: []statecheck.StateCheck{
					ruleCheck("id", knownvalue.NotNull()),
					ruleCheck("name", knownvalue.StringExact(name)),
					ruleCheck("mode", knownvalue.StringExact("active")),
					ruleCheck("description", knownvalue.StringExact("first")),
					// Never configured; reconstructed from an absent field.
					ruleCheck("authentication_state", knownvalue.StringExact("authenticated")),
					// Verbatim, not normalised: the provider sends strict_mode.
					ruleCheck("applications.saas.specific.urls",
						knownvalue.ListExact([]knownvalue.Check{knownvalue.StringExact("*://example.com/*")})),
					ruleCheck("data_controls.camera.action", knownvalue.StringExact("block")),
					// Unconfigured: the API fills every dimension with "any".
					ruleCheck("scope", emptyScope()),
					// Never configured. The API returns mfaRequired only when
					// true, and the dry run says so, so the plan and state are null.
					ruleCheck("data_controls.file_protection.file_download.before_download.mfa_required",
						knownvalue.Null()),
				},
				// PostApplyPostRefresh, not PostApply: the refresh half is what
				// catches a Read reporting the server's value differently from
				// the way the plan expressed it.
				ConfigPlanChecks: resource.ConfigPlanChecks{
					// Unconfigured scope is planned from the dry run.
					PreApply:             []plancheck.PlanCheck{plancheck.ExpectKnownValue(address, rulePath("scope"), emptyScope())},
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
			// update, read. An update and not a replacement.
			{
				Config: ruleConfigUpdated(name),
				ConfigStateChecks: []statecheck.StateCheck{
					ruleCheck("mode", knownvalue.StringExact("disabled")),
					ruleCheck("description", knownvalue.StringExact("second")),
					ruleCheck("applications.saas.specific.urls",
						knownvalue.ListExact([]knownvalue.Check{knownvalue.StringExact("*://updated.example.com/*")})),
					// Dropped from the configuration: PUT is a full replacement,
					// so it must clear rather than linger.
					ruleCheck("data_controls.camera", knownvalue.Null()),
				},
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply:             []plancheck.PlanCheck{plancheck.ExpectResourceAction(address, plancheck.ResourceActionUpdate), plancheck.ExpectKnownValue(address, rulePath("scope"), emptyScope())},
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
		},
	})
}

// Each action makes a different set of siblings valid. Walking the four asserts
// both that the new subtree arrives and that the previous one clears.
func TestAccAccessAndDataSectionRule_accessActions(t *testing.T) {
	name := acctest.RandName()

	step := func(body string, checks ...statecheck.StateCheck) resource.TestStep {
		return resource.TestStep{
			Config:            ruleConfig(name, body),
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
				ruleCheck("access.action", knownvalue.StringExact("allow")),
				ruleCheck("access.mfa_required", knownvalue.Bool(true)),
				ruleCheck("access.authentication_duration_minutes", knownvalue.StringExact("60")),
				ruleCheck("access.custom_dialog_text", knownvalue.Null()),
				ruleCheck("access.enforce_redirect", knownvalue.Null()),
				ruleCheck("access.user_prompt", knownvalue.Null()),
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
				ruleCheck("access.action", knownvalue.StringExact("block")),
				ruleCheck("access.custom_dialog_text.title", knownvalue.StringExact("Blocked")),
				ruleCheck("access.custom_dialog_text.external_link.url",
					knownvalue.StringExact("https://example.com/policy")),
				ruleCheck("access.authentication_duration_minutes", knownvalue.Null()),
				ruleCheck("access.enforce_redirect", knownvalue.Null()),
			),
			// user_prompt is valid only here.
			step(`
  access = {
    action      = "prompt"
    user_prompt = { mode = "warnAndAllow", duration_minutes = "240" }
  }
`,
				ruleCheck("access.action", knownvalue.StringExact("prompt")),
				ruleCheck("access.user_prompt.mode", knownvalue.StringExact("warnAndAllow")),
				ruleCheck("access.user_prompt.duration_minutes", knownvalue.StringExact("240")),
				ruleCheck("access.custom_dialog_text", knownvalue.Null()),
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
				ruleCheck("access.action", knownvalue.StringExact("redirect")),
				ruleCheck("access.enforce_redirect.url", knownvalue.StringExact("https://example.com/go")),
				ruleCheck("access.enforce_redirect.auto_redirect", knownvalue.Bool(true)),
				ruleCheck("access.enforce_redirect_dialog_text.title", knownvalue.StringExact("Redirecting")),
				ruleCheck("access.user_prompt", knownvalue.Null()),
			),
		},
	})
}

// The server normalises a url unless strict_mode is true, and a rewritten url
// would never match the configuration again.
func TestAccAccessAndDataSectionRule_applications(t *testing.T) {
	name := acctest.RandName()

	step := func(body string, checks ...statecheck.StateCheck) resource.TestStep {
		return resource.TestStep{
			Config:            ruleConfig(name, body),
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
				ruleCheck("applications.saas.access_mode", knownvalue.StringExact("specific")),
				ruleCheck("applications.saas.specific.urls", knownvalue.ListExact([]knownvalue.Check{
					knownvalue.StringExact("*://example.com/*"),
					knownvalue.StringExact("https://b.test/path/*"),
				})),
				ruleCheck("applications.saas.specific.web_classifications",
					knownvalue.ListExact([]knownvalue.Check{knownvalue.StringExact("Abortion")})),
				ruleCheck("applications.tenant_conditions", knownvalue.Null()),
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
				ruleCheck("applications.saas.access_mode", knownvalue.StringExact("any")),
				ruleCheck("applications.saas.specific", knownvalue.Null()),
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
				ruleCheck("applications.tenant_conditions.google.domains",
					knownvalue.ListExact([]knownvalue.Check{knownvalue.StringExact("corp.example")})),
				ruleCheck("applications.tenant_conditions.aws.regions",
					knownvalue.ListExact([]knownvalue.Check{knownvalue.StringExact("us-east-1")})),
				ruleCheck("applications.tenant_conditions.slack", knownvalue.Null()),
				ruleCheck("applications.tenant_conditions.github", knownvalue.Null()),
			),
		},
	})
}

// The field set per log level is not additive: should_log_query_params comes
// back at "on" and is dropped at "enhanced", which assigns an evidence_type.
func TestAccAccessAndDataSectionRule_tracking(t *testing.T) {
	name := acctest.RandName()

	step := func(body string, checks ...statecheck.StateCheck) resource.TestStep {
		return resource.TestStep{
			Config:            ruleConfig(name, body),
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
				ruleCheck("tracking.log_level", knownvalue.StringExact("off")),
				ruleCheck("tracking.should_log_query_params", knownvalue.Null()),
				ruleCheck("tracking.evidence_type", knownvalue.Null()),
			),
			step("\n  tracking = { log_level = \"anonymized\", session_recording = true }\n",
				ruleCheck("tracking.log_level", knownvalue.StringExact("anonymized")),
				ruleCheck("tracking.session_recording", knownvalue.Bool(true)),
				ruleCheck("tracking.should_log_query_params", knownvalue.Null()),
			),
			// should_log_query_params is accepted at this level only.
			step("\n  tracking = { log_level = \"on\", should_log_query_params = true }\n",
				ruleCheck("tracking.log_level", knownvalue.StringExact("on")),
				ruleCheck("tracking.should_log_query_params", knownvalue.Bool(true)),
				ruleCheck("tracking.evidence_type", knownvalue.Null()),
			),
			// enhanced drops should_log_query_params and assigns evidence_type.
			step("\n  tracking = { log_level = \"enhanced\" }\n",
				ruleCheck("tracking.log_level", knownvalue.StringExact("enhanced")),
				ruleCheck("tracking.evidence_type", knownvalue.StringExact("eventRecording")),
				ruleCheck("tracking.should_log_query_params", knownvalue.Null()),
			),
		},
	})
}

// The update drops controls, which is the only way to test that PUT's full
// replacement clears them.
func TestAccAccessAndDataSectionRule_dataControls(t *testing.T) {
	name := acctest.RandName()

	step := func(body string, checks ...statecheck.StateCheck) resource.TestStep {
		return resource.TestStep{
			Config:            ruleConfig(name, body),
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
				ruleCheck("data_controls.camera.action", knownvalue.StringExact("block")),
				ruleCheck("data_controls.microphone.action", knownvalue.StringExact("allow")),
				ruleCheck("data_controls.clipboard.data_in.active", knownvalue.Bool(true)),
				ruleCheck("data_controls.clipboard.data_in.exclude_omnibox", knownvalue.Bool(true)),
				ruleCheck("data_controls.clipboard.data_out", knownvalue.Null()),
				// The rest are server defaults.
				ruleCheck("data_controls.webpage_watermarking.settings.opacity_percentage", knownvalue.Int64Exact(40)),
				ruleCheck("data_controls.webpage_watermarking.settings.density_level", knownvalue.StringExact("high")),
				ruleCheck("data_controls.webpage_watermarking.settings.logo_color", knownvalue.StringExact("white")),
				ruleCheck("data_controls.web_user_interaction.selectors", knownvalue.ListExact([]knownvalue.Check{
					knownvalue.ObjectExact(map[string]knownvalue.Check{
						"name":     knownvalue.StringExact("hide-banner"),
						"selector": knownvalue.StringExact(".banner"),
					}),
				})),
				ruleCheck("data_controls.file_protection.file_download.file_size_limit.value", knownvalue.Int64Exact(10)),
				ruleCheck("data_controls.file_protection.file_download.file_size_limit.unit", knownvalue.StringExact("MB")),
				ruleCheck("data_controls.file_protection.file_upload", knownvalue.Null()),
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
				ruleCheck("data_controls.camera", knownvalue.Null()),
				ruleCheck("data_controls.clipboard", knownvalue.Null()),
				ruleCheck("data_controls.webpage_watermarking", knownvalue.Null()),
				ruleCheck("data_controls.file_protection.file_download.file_type_filter", knownvalue.Null()),
				ruleCheck("data_controls.file_protection.file_download.file_size_limit", knownvalue.Null()),
				// Never configured: absent from the dry run and the read alike.
				ruleCheck("data_controls.file_protection.file_download.before_download.mfa_required",
					knownvalue.Null()),
				ruleCheck("data_controls.file_protection.file_download.before_download.user_prompt.mode",
					knownvalue.StringExact("adminApproval")),
			),
		},
	})
}

// All four controls; the update drops three.
func TestAccAccessAndDataSectionRule_loginControls(t *testing.T) {
	name := acctest.RandName()

	step := func(body string, checks ...statecheck.StateCheck) resource.TestStep {
		return resource.TestStep{
			Config:            ruleConfig(name, body),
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
				ruleCheck("login_controls.form_login.domains",
					knownvalue.ListExact([]knownvalue.Check{knownvalue.StringExact("@corp.example")})),
				ruleCheck("login_controls.form_login.mfa_required", knownvalue.Bool(true)),
				ruleCheck("login_controls.form_login.custom_dialog_text.external_link.label",
					knownvalue.StringExact("Why")),
				ruleCheck("login_controls.passkey_login.action", knownvalue.StringExact("allow")),
				ruleCheck("login_controls.idp_login.user_prompt.mode", knownvalue.StringExact("adminApproval")),
				// Like form_login domains, these must be @-prefixed.
				ruleCheck("login_controls.social_login.google_allowed_domains",
					knownvalue.ListExact([]knownvalue.Check{knownvalue.StringExact("@corp.example")})),
			),
			step(`
  login_controls = {
    passkey_login = { action = "allow" }
  }
`,
				ruleCheck("login_controls.form_login", knownvalue.Null()),
				ruleCheck("login_controls.idp_login", knownvalue.Null()),
				ruleCheck("login_controls.social_login", knownvalue.Null()),
				ruleCheck("login_controls.passkey_login.action", knownvalue.StringExact("allow")),
			),
		},
	})
}

// An unconfigured dimension reads back as "any".
func TestAccAccessAndDataSectionRule_scope(t *testing.T) {
	name := acctest.RandName()

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheck(t) },
		ProtoV6ProviderFactories: acctest.ProviderFactories,
		CheckDestroy:             checkDestroy(t),
		Steps: []resource.TestStep{
			{
				Config: ruleConfig(name, `
  scope = {
    private_ips = { private_ips = ["10.0.0.0/8"] }
    public_ips  = { public_ips = ["203.0.113.0/24"] }
  }
`),
				ConfigStateChecks: []statecheck.StateCheck{
					ruleCheck("scope.private_ips.private_ips",
						knownvalue.ListExact([]knownvalue.Check{knownvalue.StringExact("10.0.0.0/8")})),
					ruleCheck("scope.public_ips.public_ips",
						knownvalue.ListExact([]knownvalue.Check{knownvalue.StringExact("203.0.113.0/24")})),
					ruleCheck("scope.users.is_any", knownvalue.Bool(true)),
					ruleCheck("scope.device_groups.is_any", knownvalue.Bool(true)),
					ruleCheck("scope.locations.is_any", knownvalue.Bool(true)),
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
func TestAccAccessAndDataSectionRule_preLogin(t *testing.T) {
	name := acctest.RandName()

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheck(t) },
		ProtoV6ProviderFactories: acctest.ProviderFactories,
		CheckDestroy:             checkDestroy(t),
		Steps: []resource.TestStep{
			{
				// Constraints are strict: no scope, no controls, log level off.
				Config: ruleConfig(name, `
  authentication_state = "unauthenticated"
`),
				ConfigStateChecks: []statecheck.StateCheck{
					ruleCheck("authentication_state", knownvalue.StringExact("unauthenticated")),
					ruleCheck("scope", emptyScope()),
				},
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
			// Switching back: the API stops reporting it.
			{
				Config: ruleConfig(name, `
  authentication_state = "authenticated"
`),
				ConfigStateChecks: []statecheck.StateCheck{
					ruleCheck("authentication_state", knownvalue.StringExact("authenticated")),
				},
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply:             []plancheck.PlanCheck{plancheck.ExpectResourceAction(address, plancheck.ResourceActionUpdate)},
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
		},
	})
}

// The plan carries the server's resolved values. Only the id of a new rule stays unknown, because the
// server cannot know it before creating the rule. Terraform fails the apply itself if any value
// planned as known differs from what the apply stores, which is the check that the dry run and a real
// write agree.
func TestAccAccessAndDataSectionRule_planDryRun(t *testing.T) {
	name := acctest.RandName()

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheck(t) },
		ProtoV6ProviderFactories: acctest.ProviderFactories,
		CheckDestroy:             checkDestroy(t),
		Steps: []resource.TestStep{
			{
				Config: ruleConfigBasic(name),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{
						plancheck.ExpectUnknownValue(address, ruleID()),
						plancheck.ExpectKnownValue(address, rulePath("scope"), emptyScope()),
						plancheck.ExpectKnownValue(address, rulePath("authentication_state"), knownvalue.StringExact("authenticated")),
						plancheck.ExpectKnownValue(address, rulePath("tracking").AtMapKey("log_level"), knownvalue.StringExact("off")),
					},
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
			{
				Config: ruleConfigUpdated(name),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{
						plancheck.ExpectResourceAction(address, plancheck.ResourceActionUpdate),
						plancheck.ExpectKnownValue(address, ruleID(), knownvalue.NotNull()),
						plancheck.ExpectKnownValue(address, rulePath("scope"), emptyScope()),
					},
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
		},
	})
}

// Moving the log level changes which tracking fields the server returns. The plan has to know that before
// the apply, which attribute-level pinning of the prior value could not.
func TestAccAccessAndDataSectionRule_planDryRunTrackingLevel(t *testing.T) {
	name := acctest.RandName()

	withLevel := func(level string) string {
		return ruleConfig(name, `  tracking = { log_level = "`+level+`" }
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
						plancheck.ExpectKnownValue(address, rulePath("tracking").AtMapKey("should_log_query_params"), knownvalue.NotNull()),
					},
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
		},
	})
}

// Defaults the server accepts but does not store: an inactive clipboard direction, and a false
// mfa_required. They stay in state as written, so the apply succeeds and the next plan is empty.
func TestAccAccessAndDataSectionRule_planDryRunConfiguredDefaults(t *testing.T) {
	name := acctest.RandName()
	config := ruleConfig(name, `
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
						plancheck.ExpectKnownValue(address, rulePath("data_controls").AtMapKey("clipboard").AtMapKey("data_out").AtMapKey("active"), knownvalue.Bool(false)),
						plancheck.ExpectKnownValue(address, rulePath("access").AtMapKey("mfa_required"), knownvalue.Bool(false)),
					},
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
		},
	})
}

// GET reports only the action of a pre-login rule. The plan must say the same.
func TestAccAccessAndDataSectionRule_planDryRunPrelogin(t *testing.T) {
	name := acctest.RandName()

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheck(t) },
		ProtoV6ProviderFactories: acctest.ProviderFactories,
		CheckDestroy:             checkDestroy(t),
		Steps: []resource.TestStep{
			{
				Config: ruleConfig(name, `
  authentication_state = "unauthenticated"
  access = { action = "allow" }
`),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{
						plancheck.ExpectKnownValue(address, rulePath("access").AtMapKey("mfa_required"), knownvalue.Null()),
					},
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
		},
	})
}

// A rule only the server rejects fails the plan with the server's message, before anything is written.
func TestAccAccessAndDataSectionRule_planDryRunServerRejects(t *testing.T) {
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheck(t) },
		ProtoV6ProviderFactories: acctest.ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: ruleConfig(acctest.RandName(), `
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
