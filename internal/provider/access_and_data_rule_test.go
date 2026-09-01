// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/acctest"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/knownvalue"
	"github.com/hashicorp/terraform-plugin-testing/statecheck"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
	"github.com/hashicorp/terraform-plugin-testing/tfjsonpath"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/client"
)

const accessAndDataRuleResourceName = "pb_access_and_data_rule.test"

// resource.Test rather than ParallelTest: the API fails on concurrent policy
// rule creation (KNOWN_ISSUES.md).

func TestAccAccessAndDataRule_basic(t *testing.T) {
	rName := acctest.RandomWithPrefix("tf-acc-test")

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testAccPreCheck(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testAccCheckAccessAndDataRuleDestroy,
		Steps: []resource.TestStep{
			{
				Config: testAccAccessAndDataRuleConfig_basic(rName, "allow"),
				ConfigStateChecks: []statecheck.StateCheck{
					statecheck.ExpectKnownValue(accessAndDataRuleResourceName,
						tfjsonpath.New("name"), knownvalue.StringExact(rName)),
					statecheck.ExpectKnownValue(accessAndDataRuleResourceName,
						tfjsonpath.New("access").AtMapKey("action"), knownvalue.StringExact("allow")),
					statecheck.ExpectKnownValue(accessAndDataRuleResourceName,
						tfjsonpath.New("tracking").AtMapKey("log_level"), knownvalue.StringExact("on")),
					statecheck.ExpectKnownValue(accessAndDataRuleResourceName,
						tfjsonpath.New("id"), knownvalue.NotNull()),
					statecheck.ExpectKnownValue(accessAndDataRuleResourceName,
						tfjsonpath.New("priority"), knownvalue.NotNull()),
				},
			},
			{
				Config: testAccAccessAndDataRuleConfig_basic(rName, "block"),
				ConfigStateChecks: []statecheck.StateCheck{
					statecheck.ExpectKnownValue(accessAndDataRuleResourceName,
						tfjsonpath.New("access").AtMapKey("action"), knownvalue.StringExact("block")),
				},
			},
			{
				ResourceName:      accessAndDataRuleResourceName,
				ImportState:       true,
				ImportStateVerify: true,
			},
		},
	})
}

func TestAccAccessAndDataRule_disappears(t *testing.T) {
	rName := acctest.RandomWithPrefix("tf-acc-test")

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testAccPreCheck(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testAccCheckAccessAndDataRuleDestroy,
		Steps: []resource.TestStep{
			{
				Config:             testAccAccessAndDataRuleConfig_basic(rName, "allow"),
				Check:              testAccCheckAccessAndDataRuleDisappears(t, accessAndDataRuleResourceName),
				ExpectNonEmptyPlan: true,
			},
		},
	})
}

func testAccAccessAndDataRuleConfig_basic(rName, action string) string {
	return fmt.Sprintf(`
resource "pb_access_and_data_rule" "test" {
  name = %[1]q
  mode = "active"

  scope = {
    users = { is_any = true }
  }

  access = { action = %[2]q }

  # applications carries minProperties: 1, so at least one category must be set.
  applications = {
    saas = { access_mode = "any" }
  }

  tracking = { log_level = "on" }
}
`, rName, action)
}

func testAccCheckAccessAndDataRuleDisappears(t *testing.T, name string) resource.TestCheckFunc {
	return func(s *terraform.State) error {
		rs, ok := s.RootModule().Resources[name]
		if !ok {
			return fmt.Errorf("%s not found in state", name)
		}
		id := rs.Primary.Attributes["id"]
		c := accessDataRuleClient{http: testAccClient(t)}
		if err := c.DeleteAccessAndDataRule(context.Background(), id); err != nil {
			return fmt.Errorf("deleting access and data rule (%s) out of band: %w", id, err)
		}
		return nil
	}
}

func testAccCheckAccessAndDataRuleDestroy(s *terraform.State) error {
	var c *accessDataRuleClient
	ctx := context.Background()

	for _, rs := range s.RootModule().Resources {
		if rs.Type != "pb_access_and_data_rule" {
			continue
		}
		if c == nil {
			raw, err := testAccDestroyClient()
			if err != nil {
				return err
			}
			c = &accessDataRuleClient{http: raw}
		}
		id := rs.Primary.Attributes["id"]
		_, err := c.GetAccessAndDataRule(ctx, id)
		if errors.Is(err, client.ErrNotFound) {
			continue
		}
		if err != nil {
			return fmt.Errorf("checking access and data rule (%s) was destroyed: %w", id, err)
		}
		return fmt.Errorf("access and data rule (%s) still exists", id)
	}
	return nil
}

// The round-trip test in access_and_data_rule_roundtrip_test.go proves our
// conversions preserve the tree, but it never contacts the API: it uses our own
// body types on both sides, and its fixture is derived from the OpenAPI spec.
// This session established repeatedly that the spec and the server disagree —
// sectionId documented valid on rule create but returning 500, latest marked
// optional but required, csZtaScore's score types silently mutually exclusive.
//
// These rules close that gap. Each carries as much of the tree as the API will
// take at once, and the detector is Terraform itself: if the server discards a
// field it accepted, the apply fails with "provider produced inconsistent result
// after apply". That is exactly how the csZtaScore behaviour surfaced.
//
// Three rules rather than one because some fields cannot coexist, and because a
// failure in a smaller rule says more about where the problem is.

// Rule 1: access and applications, including all eight tenant_conditions
// vendors and every accessMode variant.
func testAccAccessAndDataRuleConfig_maximalAccess(rName string) string {
	return fmt.Sprintf(`
resource "pb_access_and_data_rule" "test" {
  name = %[1]q
  mode = "active"

  scope = { users = { is_any = true } }

  # Every one of these pairings is enforced by the handler and appears nowhere
  # in the schema: customDialogText requires action "block", customLabel requires
  # addressBarLabel "custom", authenticationDurationMinutes requires mfaRequired,
  # and userPrompt is only valid when action is "prompt" — so it cannot appear
  # here at all and is covered under data_controls instead.
  access = {
    action                          = "block"
    address_bar_label               = "custom"
    mfa_required                    = true
    authentication_duration_minutes = "60"
    custom_dialog_text = {
      title         = "access-title"
      description   = "access-description"
      external_link = { label = "access-link", url = "https://example.com/access" }
    }
    custom_label  = { color = "#F01370", icon = "Bank", name = "access-label" }
    webpage_frame = { color = "#0094FF", text = "access-frame" }
  }

  applications = {
    saas = {
      access_mode = "specific"
      specific = {
        # The response returns urls as bare strings, so strict_mode comes back
        # only because the state mapping pairs it with what was sent.
        urls = [{ url = "https://example.com/saas", strict_mode = true }]
      }
    }
    private            = { access_mode = "none" }
    local_desktop      = { access_mode = "none" }
    non_web            = { access_mode = "anyAdminDefined", allow_manual_connection = true }
    application_groups = { access_mode = "none" }

    # Eight vendors, three shapes: google/google_cloud_console are both
    # {domains}, claudeai/openai both {account_ids, domains}.
    tenant_conditions = {
      aws                  = { account_ids = ["123456789012"], regions = ["eu-west-1"] }
      claudeai             = { account_ids = ["claudeai-account"], domains = ["claudeai.example"] }
      openai               = { account_ids = ["openai-account"], domains = ["openai.example"] }
      github               = { account_ids = ["github-account"] }
      google               = { domains = ["google.example"] }
      google_cloud_console = { domains = ["gcc.example"] }
      microsoft365         = { domains = ["m365.example"], resource_hosts = ["m365-host"] }
      slack                = { workspace_names = ["slack-workspace"] }
    }
  }

  tracking = {
    log_level                        = "on"
    session_recording                = true
    should_log_query_params          = true
    should_log_spa_navigation_events = true
  }
}
`, rName)
}

// Rule 2: data_controls, the largest tree and the one with the most gating.
func testAccAccessAndDataRuleConfig_maximalDataControls(rName string) string {
	return fmt.Sprintf(`
resource "pb_access_and_data_rule" "test" {
  name = %[1]q
  mode = "active"

  scope        = { users = { is_any = true } }
  access       = { action = "allow" }
  applications = { saas = { access_mode = "any" } }
  tracking     = { log_level = "on" }

  data_controls = {
    camera                       = { action = "block" }
    microphone                   = { action = "block" }
    developer_tools_on_web_pages = { action = "block" }
    share_with_ai_assistant      = { action = "block" }

    user_agent        = { mode = "custom", additional_component = "dc-agent" }
    custom_http_header = { mode = "custom", custom_header_name = "X-DC", custom_header_value = "dc" }

    clipboard = {
      data_in  = { active = true, action = "allow" }
      data_out = { active = true, action = "block" }
    }

    print = {
      action      = "allow"
      user_prompt = { mode = "adminApproval", duration_minutes = "60" }
    }

    read_only_webpage = { action = "disable" }
    # typing_guard is bound to the tenant's data profile, same as
    # webpage_data_masking, and cannot be set without tenant setup.
    gen_aiprompt        = { action = "block" }
    # oauth_protection is gated by tenant capability ("not available for this
    # tenant"), so it cannot be exercised here.
    live_page_scanning = { action = "enable" }
    screenshot          = { action = "block" }
    # webpage_data_masking is bound to the tenant's data profile ("the selected
    # data profile is not compatible..."), so it needs tenant setup a test cannot
    # do. Covered by the round-trip test instead.

    webpage_watermarking = {
      action = "enable"
      settings = {
        density_level      = "high"
        logo_color         = "white"
        opacity_percentage = 42
        rotation_degrees   = "45"
        show_company_logo  = true
        show_qr_code       = false
        show_text_details  = true
      }
    }

    # selectors must be empty when action is disable.
    web_user_interaction = {
      action    = "enable"
      selectors = [{ name = "dc-selector", selector = ".dc" }]
    }

    file_protection = {
      # Filters require applyOn "specific"; with the default "any" the server
      # rejects them outright.
      file_download = {
        action           = "block"
        apply_on         = "specific"
        file_size_limit  = { operator = "lessThan", value = 10, unit = "MB" }
        file_type_filter = { operator = "in", custom_extensions = ["exe"] }
        before_download  = { mfa_required = true }
      }
      file_upload = {
        action          = "block"
        apply_on        = "specific"
        file_size_limit = { operator = "greaterThan", value = 20, unit = "KB" }
        before_upload   = { mfa_required = false }
      }
    }
  }
}
`, rName)
}

// Rule 3: login_controls — all four login types, each carrying the shapes that
// repeat across them.
func testAccAccessAndDataRuleConfig_maximalLoginControls(rName string) string {
	return fmt.Sprintf(`
resource "pb_access_and_data_rule" "test" {
  name = %[1]q
  mode = "active"

  scope        = { users = { is_any = true } }
  access       = { action = "allow" }
  applications = { saas = { access_mode = "any" } }
  tracking     = { log_level = "on" }

  login_controls = {
    # mfaRequired is rejected when action is blockAll, another handler-only rule.
    form_login = {
      action = "blockAll"
      user_prompt  = { mode = "adminApproval", duration_minutes = "60" }
      custom_dialog_text = {
        title         = "form-title"
        external_link = { label = "form-link", url = "https://example.com/form" }
      }
    }
    idp_login = {
      action      = "blockAll"
      user_prompt = { mode = "adminApproval", duration_minutes = "240" }
    }
    # userPrompt is rejected when action is allow.
    # mfaRequired is rejected for both allow and block; userPrompt only for allow.
    passkey_login = {
      action      = "block"
      user_prompt = { mode = "adminApproval", duration_minutes = "540" }
    }
    # userPrompt is rejected for allowAll; blockSpecific is the only other value.
    social_login = {
      action      = "blockSpecific"
      providers   = ["google", "github"]
      user_prompt = { mode = "adminApproval", duration_minutes = "720" }
    }
  }
}
`, rName)
}

func TestAccAccessAndDataRule_maximal(t *testing.T) {
	for _, tc := range []struct {
		name   string
		config func(string) string
	}{
		{"access_and_applications", testAccAccessAndDataRuleConfig_maximalAccess},
		{"data_controls", testAccAccessAndDataRuleConfig_maximalDataControls},
		{"login_controls", testAccAccessAndDataRuleConfig_maximalLoginControls},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rName := acctest.RandomWithPrefix("tf-acc-test")
			resource.Test(t, resource.TestCase{
				PreCheck:                 func() { testAccPreCheck(t) },
				ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
				CheckDestroy:             testAccCheckAccessAndDataRuleDestroy,
				Steps: []resource.TestStep{
					{
						// A clean apply means the server echoed back everything it
						// was sent. Anything it silently discards fails here.
						Config: tc.config(rName),
					},
					{
						// And the plan settles, so nothing was quietly normalised.
						Config:   tc.config(rName),
						PlanOnly: true,
					},
				},
			})
		})
	}
}

func testAccAccessAndDataRuleConfig_controlRemoval(rName string, microphone bool) string {
	mic := ""
	if microphone {
		mic = `    microphone = { action = "block" }`
	}
	return fmt.Sprintf(`
resource "pb_access_and_data_rule" "test" {
  name = %[1]q
  mode = "active"

  scope        = { users = { is_any = true } }
  access       = { action = "allow" }
  applications = { saas = { access_mode = "any" } }
  tracking     = { log_level = "on" }

  data_controls = {
    camera = { action = "block" }
%[2]s

    # clipboard is configured but leaves most of its fields unset. Those are
    # Optional+Computed, so they go unknown and are pinned — which is the case
    # removing microphone has to survive.
    clipboard = {
      data_in  = { active = true, action = "allow" }
      data_out = { active = true, action = "block" }
    }
  }
}
`, rName, mic)
}

// Deleting one control from a configured data_controls really deletes it.
//
// Worth keeping even though nothing under data_controls is pinned any more: it is
// the property the Optional change on the controls exists to provide, and it broke
// under every earlier arrangement. With the controls Optional+Computed and the
// subtree pinned, this failed with "expected nil value for Null check, got: map" --
// the deleted control came back from prior state.
//
// clipboard stays configured on purpose, with most of its fields unset, so the
// step also covers a control whose children the server fills in.
func TestAccAccessAndDataRule_removesAWholeControl(t *testing.T) {
	rName := acctest.RandomWithPrefix("tf-acc-test")

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testAccPreCheck(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		CheckDestroy:             testAccCheckAccessAndDataRuleDestroy,
		Steps: []resource.TestStep{
			{
				Config: testAccAccessAndDataRuleConfig_controlRemoval(rName, true),
				ConfigStateChecks: []statecheck.StateCheck{
					statecheck.ExpectKnownValue(accessAndDataRuleResourceName,
						tfjsonpath.New("data_controls").AtMapKey("microphone").AtMapKey("action"),
						knownvalue.StringExact("block")),
				},
			},
			{
				// microphone is gone from the configuration.
				Config: testAccAccessAndDataRuleConfig_controlRemoval(rName, false),
				ConfigStateChecks: []statecheck.StateCheck{
					// The deleted control is really gone, not restored by the pin.
					statecheck.ExpectKnownValue(accessAndDataRuleResourceName,
						tfjsonpath.New("data_controls").AtMapKey("microphone"), knownvalue.Null()),
					// Its neighbours are untouched.
					statecheck.ExpectKnownValue(accessAndDataRuleResourceName,
						tfjsonpath.New("data_controls").AtMapKey("camera").AtMapKey("action"),
						knownvalue.StringExact("block")),
					statecheck.ExpectKnownValue(accessAndDataRuleResourceName,
						tfjsonpath.New("data_controls").AtMapKey("clipboard").
							AtMapKey("data_out").AtMapKey("action"),
						knownvalue.StringExact("block")),
				},
			},
		},
	})
}
