// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"fmt"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/acctest"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/knownvalue"
	"github.com/hashicorp/terraform-plugin-testing/statecheck"
	"github.com/hashicorp/terraform-plugin-testing/tfjsonpath"
)

// TestAccSecurityRule_allControlShapes sets one control from each of the 24
// distinct shapes in a single rule and asserts the whole tree round-trips.
//
// The unit tests prove the tfsdk tags match the schema and the json keys are
// spelled right, but not that the API accepts each shape or that values survive
// the trip. That gap matters most for the five controls with nested lists and for
// authentication_factor, whose schema is a flattened discriminated union that the
// server has never been asked to accept in this form.
func TestAccSecurityRule_allControlShapes(t *testing.T) {
	rName := acctest.RandomWithPrefix("tf-acc-test")
	ctrl := func(path ...string) tfjsonpath.Path {
		p := tfjsonpath.New("controls")
		for _, s := range path {
			p = p.AtMapKey(s)
		}
		return p
	}

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testAccPreCheck(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testAccCheckSecurityRuleDestroy,
		Steps: []resource.TestStep{
			{
				Config: testAccSecurityRuleConfig_allShapes(rName),
				ConfigStateChecks: []statecheck.StateCheck{
					// Shared shapes.
					statecheck.ExpectKnownValue(securityRuleResourceName,
						ctrl("advanced_browser_protection", "action"), knownvalue.StringExact("enable")),
					statecheck.ExpectKnownValue(securityRuleResourceName,
						ctrl("java_script_v8jit_and_web_assembly", "excluded_domains"),
						knownvalue.ListExact([]knownvalue.Check{knownvalue.StringExact("jit.example.com")})),
					statecheck.ExpectKnownValue(securityRuleResourceName,
						ctrl("authentication_server_allowlist", "included_domains"),
						knownvalue.ListExact([]knownvalue.Check{knownvalue.StringExact("auth.example.com")})),

					// Nested lists — the highest-risk conversions.
					statecheck.ExpectKnownValue(securityRuleResourceName,
						ctrl("allowed_or_blocked_extensions", "extensions"),
						knownvalue.ListExact([]knownvalue.Check{
							knownvalue.ObjectExact(map[string]knownvalue.Check{
								"id": knownvalue.StringExact("abcdefghijklmnopabcdefghijklmnop"),
							}),
						})),
					statecheck.ExpectKnownValue(securityRuleResourceName,
						ctrl("internet_explorer_compatibility_mode", "sites"),
						knownvalue.ListExact([]knownvalue.Check{
							knownvalue.ObjectExact(map[string]knownvalue.Check{
								"url":           knownvalue.StringExact("https://legacy.example.com/*"),
								"document_mode": knownvalue.StringExact("IE8"),
							}),
						})),
					statecheck.ExpectKnownValue(securityRuleResourceName,
						ctrl("launching_external_applications", "exceptions"),
						knownvalue.ListExact([]knownvalue.Check{
							knownvalue.ObjectExact(map[string]knownvalue.Check{
								"action":           knownvalue.StringExact("alwaysAllow"),
								"name":             knownvalue.StringExact("Zoom"),
								"protocol_schemes": knownvalue.ListExact([]knownvalue.Check{knownvalue.StringExact("zoommtg")}),
							}),
						})),

					// Flattened discriminated union.
					statecheck.ExpectKnownValue(securityRuleResourceName,
						ctrl("authentication_factor", "method"), knownvalue.StringExact("pinCode")),
					statecheck.ExpectKnownValue(securityRuleResourceName,
						ctrl("authentication_factor", "pin_code", "min_length"), knownvalue.Int64Exact(6)),
					// The variants not selected by the discriminator stay null.
					statecheck.ExpectKnownValue(securityRuleResourceName,
						ctrl("authentication_factor", "passkey"), knownvalue.Null()),

					// Int and bool leaves.
					statecheck.ExpectKnownValue(securityRuleResourceName,
						ctrl("concurrent_number_of_devices", "max_total_devices"), knownvalue.Int64Exact(5)),
				},
			},
			{
				ResourceName:      securityRuleResourceName,
				ImportState:       true,
				ImportStateVerify: true,
				// The API accepts allowSaveAsPdf but never returns it. On a managed
				// resource the prior value is merged back in; on import there is no
				// prior value, so it cannot be recovered at all.
				ImportStateVerifyIgnore: []string{
					"controls.allowed_printers.allow_save_as_pdf",
				},
			},
		},
	})
}

// testAccSecurityRuleConfig_allShapes covers one control per distinct shape.
//
// Optional leaves are set only where they exercise a conversion we wrote (nested
// lists, the flattened union, int and list leaves). Several other optional fields
// are gated per tenant and rejected as "not available"; that is an API/spec
// mismatch, not something this test needs to chase.
func testAccSecurityRuleConfig_allShapes(rName string) string {
	return fmt.Sprintf(`
resource "pb_security_rule" "test" {
  name = %[1]q
  mode = "active"

  scope = {
    users = { is_any = true }
  }

  controls = {
    # {action}
    advanced_browser_protection = { action = "enable" }

    # {action, excluded_domains}
    java_script_v8jit_and_web_assembly = {
      # The server normalises disableJitAndWebAssembly to
      # disableAdvancedOptimizations and returns the latter, so configuring the
      # former fails every apply with "inconsistent result". Both are valid in
      # the schema. Reproduced 2/2 on the current tenant; it passed on the
      # previous one, so it is tenant- or flag-dependent. See API_REQUESTS #2.
      action = "disableAdvancedOptimizations"
      excluded_domains = ["jit.example.com"]
    }

    # {action, included_domains}
    authentication_server_allowlist = {
      action           = "allowList"
      included_domains = ["auth.example.com"]
    }

    # nested list of objects
    allowed_or_blocked_extensions = {
      mode       = "blockByListOrRisk"
      extensions = [{ id = "abcdefghijklmnopabcdefghijklmnop" }]
    }

    # nested list of objects, required
    internet_explorer_compatibility_mode = {
      sites = [{ url = "https://legacy.example.com/*", document_mode = "IE8" }]
    }

    # nested list whose objects themselves contain a list
    launching_external_applications = {
      action = "askUser"
      exceptions = [{
        action           = "alwaysAllow"
        name             = "Zoom"
        protocol_schemes = ["zoommtg"]
      }]
    }

    # flattened discriminated union
    authentication_factor = {
      method   = "pinCode"
      pin_code = { min_length = 6, max_failed_attempts = 5 }
    }

    # int leaves
    concurrent_number_of_devices = {
      action            = "limited"
      limit_mode        = "byTotalDevices"
      max_total_devices = 5
    }

    # list leaf
    block_extensions_by_permissions = {
      action              = "blockByPermission"
      blocked_permissions = ["clipboardWrite"]
    }

    # remaining shapes, required fields only
    allowed_printers                  = { action = "allowAny" }
    browser_lock                      = { action = "enable", idle_timeout_minutes = 15 }
    browser_self_protection           = { action = "enable", enforcement = "block" }
    cookies                           = { action = "clearOnSessionEnd" }
    dns_over_https                    = { action = "enable", failure_mode = "blockOnFailure" }
    enhanced_tracking_protection      = { action = "enable" }
    flush_browser_data                = { action = "enable", trigger = "browserClose", data_types = ["cookiesAndSiteData"] }
    force_https                       = { action = "enable" }
    keylogging_protection             = { action = "enable" }
    legacy_password_manager           = { action = "enable" }
    local_network_access_restrictions = { action = "enable" }
    open_links_in_external_apps       = { action = "alwaysAllow" }
    password_manager                  = { action = "enable" }
    session_refresh                   = { action = "enable" }
    trusted_certificate_authorities   = { mode = "deviceTrustStore" }
  }
}
`, rName)
}
