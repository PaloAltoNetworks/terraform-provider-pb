// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

// Acceptance tests live in the external test package so they can use
// internal/provider/acctest, which imports the provider registry. Keeping them
// here rather than in package customizationrule is what avoids an import cycle.
//
// The four standard tests — CRUD, import, drift, disappears — are not a generic
// checklist. Each is a bug this provider has shipped. The fifth is specific to
// this resource; the comment on it says which bug it would catch.
//
// They use resource.Test, so the cases run one after another. Policy rules
// cannot use resource.ParallelTest: creating them concurrently in one tenant
// makes the API fail some of the creates.
package customizationrule_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/knownvalue"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
	"github.com/hashicorp/terraform-plugin-testing/statecheck"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
	"github.com/hashicorp/terraform-plugin-testing/tfjsonpath"

	"github.com/PaloAltoNetworks/terraform-provider-prismabrowser/internal/provider/acctest"
	"github.com/PaloAltoNetworks/terraform-provider-prismabrowser/internal/provider/client"
	"github.com/PaloAltoNetworks/terraform-provider-prismabrowser/internal/provider/resources/customizationrule"
)

const (
	address  = "prismabrowser_customization_rule.test"
	typeName = "prismabrowser_customization_rule"
)

// CRUD walks the full cycle: create, read, update, read, delete, read.
//
// Only create and update are steps in the ordinary sense. Each read is the
// refresh Terraform runs after an apply, asserted as an empty plan — a resource
// whose Optional+Computed attributes go unknown on every plan never converges.
// Delete and the read after it are the framework's teardown and checkDestroy,
// which asks the API directly whether the object survived.
func TestAccCustomizationRule_CRUD(t *testing.T) {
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
					check("mode", knownvalue.StringExact("disabled")),
					check("description", knownvalue.StringExact("managed by the acceptance suite")),
					check("controls.incognito.action", knownvalue.StringExact("block")),
					check("controls.theme_color.color", knownvalue.StringExact("#102A43")),
					check("controls.home_page.custom_url",
						knownvalue.StringExact("https://intranet.example.com")),
					// Filled in by the API, never sent. Null here means the
					// response was not folded into state.
					check("controls.home_page.recommended", knownvalue.NotNull()),
					// Not configured, and the API does not return it.
					check("controls.sidebar", knownvalue.Null()),
					check("scope", knownvalue.NotNull()),
				},
				// PostApplyPostRefresh, not PostApply: the refresh half is what
				// catches a Read reporting the server's value differently from
				// the way the plan expressed it.
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
			// update, read. An update and not a replacement.
			{
				Config: configUpdated(name),
				ConfigStateChecks: []statecheck.StateCheck{
					check("mode", knownvalue.StringExact("active")),
					check("description", knownvalue.StringExact("updated by the acceptance suite")),
					check("controls.theme_color.color", knownvalue.StringExact("#334E68")),
					check("controls.search_suggestions.action", knownvalue.StringExact("disable")),
				},
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply:             []plancheck.PlanCheck{plancheck.ExpectResourceAction(address, plancheck.ResourceActionUpdate)},
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
			// remove a control, read. home_page carries API-filled children,
			// so this also catches a removed control whose computed values
			// linger in the plan or come back on refresh.
			{
				Config: configControlRemoved(name),
				ConfigStateChecks: []statecheck.StateCheck{
					check("controls.home_page", knownvalue.Null()),
					check("controls.incognito.action", knownvalue.StringExact("block")),
					check("controls.search_suggestions.action", knownvalue.StringExact("disable")),
				},
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply:             []plancheck.PlanCheck{plancheck.ExpectResourceAction(address, plancheck.ResourceActionUpdate)},
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
		},
	})
}

// Import: whatever the API accepts and never echoes cannot be recovered without
// prior state, so it must be declared rather than quietly diverging. The ignore
// list is declared next to the resource, so the reason lives with the code that
// causes it.
//
// Imported twice: once from a small configuration and once from a maximal one
// covering every control reachable without an uploaded asset or a licence gate.
// A tag error on a control no small config sets shows up only in the second.
func TestAccCustomizationRule_import(t *testing.T) {
	name := acctest.RandName()

	steps := []resource.TestStep{
		{Config: configBasic(name)},
		{
			ResourceName:            address,
			ImportState:             true,
			ImportStateVerify:       true,
			ImportStateVerifyIgnore: customizationrule.ImportIgnores(),
		},
	}

	// history_collection is rejected unless the scope names specific users, so
	// the maximal configuration cannot use is_any and cannot invent an id
	// either. Without a real one the small case still runs.
	if users := os.Getenv(acctest.EnvUserIDs); users != "" {
		steps = append(steps,
			resource.TestStep{
				Config: configMaximal(name, strings.Split(users, ",")[0]),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
			resource.TestStep{
				ResourceName:            address,
				ImportState:             true,
				ImportStateVerify:       true,
				ImportStateVerifyIgnore: customizationrule.ImportIgnores(),
			},
		)
	} else {
		t.Logf("%s not set — importing the small configuration only", acctest.EnvUserIDs)
	}

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheck(t) },
		ProtoV6ProviderFactories: acctest.ProviderFactories,
		CheckDestroy:             checkDestroy(t),
		Steps:                    steps,
	})
}

// Drift mutates the object out of band; the next plan must propose putting it
// back. A Read that folds the response into prior state too generously reports
// no drift at all. The assertion is ExpectResourceAction(Update) rather than a
// non-empty plan: if Read missed the change the plan is empty, and this says so.
func TestAccCustomizationRule_drift(t *testing.T) {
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
func TestAccCustomizationRule_disappears(t *testing.T) {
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

// agent_detection is returned by the API only when it is true. Configured as
// false it comes back absent, and without the fixup in falsebooleans.go state
// holds null against a configuration that says false — the apply then fails
// with "was cty.False, but now null".
//
// No unit test catches this: a Go struct literal never calls UnmarshalJSON, and
// the encoding tests never make a round trip. This is the one case that needs
// a real apply.
func TestAccCustomizationRule_agentDetectionFalse(t *testing.T) {
	name := acctest.RandName()

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheck(t) },
		ProtoV6ProviderFactories: acctest.ProviderFactories,
		CheckDestroy:             checkDestroy(t),
		Steps: []resource.TestStep{{
			Config: configAgentDetectionFalse(name),
			ConfigStateChecks: []statecheck.StateCheck{
				check("controls.internal_network_detection.action", knownvalue.StringExact("enabled")),
				check("controls.internal_network_detection.agent_detection", knownvalue.Bool(false)),
			},
			ConfigPlanChecks: resource.ConfigPlanChecks{
				PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
			},
		}},
	})
}

// Dotted paths, so a nested control reads as one string. tfjsonpath.New takes
// a single key, not a path.
func check(attribute string, want knownvalue.Check) statecheck.StateCheck {
	return statecheck.ExpectKnownValue(address, jsonPath(attribute), want)
}

func jsonPath(attribute string) tfjsonpath.Path {
	parts := strings.Split(attribute, ".")
	path := tfjsonpath.New(parts[0])
	for _, part := range parts[1:] {
		path = path.AtMapKey(part)
	}
	return path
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
	_, err := customizationrule.NewAPI(c).Read(ctx, id)
	return err
}

func deleteOne(ctx context.Context, c *client.Client, id string) error {
	return customizationrule.NewAPI(c).Delete(ctx, id)
}

// drift changes the object behind Terraform's back so the next plan has
// something to correct. PUT is a full replacement, so resend the whole body
// with one field altered.
func drift(ctx context.Context, c *client.Client, id string) error {
	api := customizationrule.NewAPI(c)
	got, err := api.Read(ctx, id)
	if err != nil {
		return fmt.Errorf("reading before drift: %w", err)
	}
	// Flip a control the configuration pins.
	got.Controls.Incognito.Action = "allow"
	_, err = api.Update(ctx, id, customizationrule.Body{
		Name:        got.Name,
		Mode:        got.Mode,
		Description: got.Description,
		Controls:    got.Controls,
	})
	return err
}

func configBasic(name string) string {
	return fmt.Sprintf(`
resource "prismabrowser_customization_rule" "test" {
  name        = %[1]q
  mode        = "disabled"
  description = "managed by the acceptance suite"

  scope = {
    users     = { is_any = true }
    locations = { locations = ["US", "DE"] }
  }

  controls = {
    incognito = { action = "block" }

    theme_color = {
      mode  = "custom"
      color = "#102A43"
    }

    home_page = {
      mode       = "customUrl"
      custom_url = "https://intranet.example.com"
    }

    deployment_upgrade = {
      mode                     = "lts"
      patch_delay_days         = 3
      major_release_delay_days = 7
    }
  }
}
`, name)
}

func configUpdated(name string) string {
	return fmt.Sprintf(`
resource "prismabrowser_customization_rule" "test" {
  name        = %[1]q
  mode        = "active"
  description = "updated by the acceptance suite"

  scope = {
    users     = { is_any = true }
    locations = { locations = ["US", "DE", "FR"] }
  }

  controls = {
    incognito = { action = "block" }

    theme_color = {
      mode  = "custom"
      color = "#334E68"
    }

    home_page = {
      mode       = "customUrl"
      custom_url = "https://intranet.example.com"
    }

    deployment_upgrade = {
      mode                     = "lts"
      patch_delay_days         = 3
      major_release_delay_days = 7
    }

    search_suggestions = { action = "disable" }
  }
}
`, name)
}

// configUpdated without home_page.
func configControlRemoved(name string) string {
	return fmt.Sprintf(`
resource "prismabrowser_customization_rule" "test" {
  name        = %[1]q
  mode        = "active"
  description = "updated by the acceptance suite"

  scope = {
    users     = { is_any = true }
    locations = { locations = ["US", "DE", "FR"] }
  }

  controls = {
    incognito = { action = "block" }

    theme_color = {
      mode  = "custom"
      color = "#334E68"
    }

    deployment_upgrade = {
      mode                     = "lts"
      patch_delay_days         = 3
      major_release_delay_days = 7
    }

    search_suggestions = { action = "disable" }
  }
}
`, name)
}

// A policy value is JSON of any type. The API rejects a boolean or array sent as
// a string, and a Read that expects a string cannot decode the real type back.
// Policies are allowlisted per tenant; these three are allowed on staging.
func TestAccCustomizationRule_enterprisePolicies(t *testing.T) {
	name := acctest.RandName()

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheck(t) },
		ProtoV6ProviderFactories: acctest.ProviderFactories,
		CheckDestroy:             checkDestroy(t),
		Steps: []resource.TestStep{
			{
				Config: configEnterprisePolicies(name),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
			{
				ResourceName:            address,
				ImportState:             true,
				ImportStateVerify:       true,
				ImportStateVerifyIgnore: customizationrule.ImportIgnores(),
			},
		},
	})
}

func configEnterprisePolicies(name string) string {
	return fmt.Sprintf(`
resource "prismabrowser_customization_rule" "test" {
  name = %[1]q
  mode = "disabled"

  controls = {
    enterprise_browser_policies = {
      mode = "enabled"
      policies = [
        { policy = "HighEfficiencyModeEnabled", value = jsonencode(true) },
        { policy = "URLBlocklist", value = jsonencode(["a.example.com", "b.example.com"]) },
        { policy = "AlternativeBrowserPath", value = jsonencode("C:\\alt.exe") },
      ]
    }
  }
}
`, name)
}

func configAgentDetectionFalse(name string) string {
	return fmt.Sprintf(`
resource "prismabrowser_customization_rule" "test" {
  name = %[1]q
  mode = "disabled"

  controls = {
    internal_network_detection = {
      action          = "enabled"
      agent_detection = false

      host_detection = {
        fqdn                  = "intranet.example.com"
        expected_ip_addresses = ["10.0.0.1"]
      }
    }
  }
}
`, name)
}

func configMaximal(name, userID string) string {
	return fmt.Sprintf(`
resource "prismabrowser_customization_rule" "test" {
  name        = %[1]q
  mode        = "disabled"
  description = "every control we can reach without an uploaded asset"

  scope = {
    users       = { users = [%[2]q] }
    locations   = { locations = ["US", "DE", "FR"] }
    private_ips = { private_ips = ["10.0.0.0/8"] }
  }

  controls = {
    admin_messages = {
      mode = "enabled"
      messages = [{
        title              = "Welcome"
        description        = "Read the policy"
        external_link      = "https://intranet.example.com/policy"
        external_link_name = "Policy"
      }]
    }

    auto_launch_external_applications = {
      action = "bypassPrompt"
      rules  = [{ protocol = "msteams", allowed_origins = ["https://teams.example.com"] }]
    }

    automatic_client_certificate_selection = {
      action = "enable"
      rules = [{
        url_patterns = ["https://secure.example.com"]
        filter       = { issuer = { common_name = "Acme CA" } }
      }]
    }

    background_image = { mode = "defaultBackground" }
    brand_color      = { mode = "custom", color = "#102A43" }
    browser_icon     = { mode = "usePrismaBrowserIcon" }
    company_logo     = { mode = "noCompanyLogo" }
    company_name     = { mode = "setName", name = "Acme" }

    custom_browser_preferences = { mode = "enabled", preferences = "{\"a\":1}" }
    custom_profile_preferences = { mode = "enabled", preferences = "{\"b\":2}" }

    custom_notice = {
      action      = "showNotice"
      frequency   = "onlyOnce"
      title       = "Notice"
      description = "Please read"
    }

    default_search_provider = { action = "enable", provider = "Google" }

    deployment_upgrade = {
      mode                     = "lts"
      patch_delay_days         = 3
      major_release_delay_days = 7
    }

    desktop_sharing    = { action = "allow" }
    history_collection = { action = "enable" }
    home_page          = { mode = "customUrl", custom_url = "https://intranet.example.com" }
    incognito          = { action = "block" }

    internal_network_detection = {
      action          = "enabled"
      agent_detection = false
      host_detection = {
        fqdn                  = "intranet.example.com"
        expected_ip_addresses = ["10.0.0.1"]
      }
    }

    managed_shortcuts = {
      mode      = "setShortcuts"
      shortcuts = [{ name = "Intranet", url = "https://intranet.example.com", pinned = true }]
    }

    microsoft_auto_sso = { action = "enable" }
    new_tab_page       = { page_type = "customUrl", custom_url = "https://intranet.example.com" }

    on_browser_startup = {
      action       = "openUrls"
      urls_to_open = ["https://intranet.example.com"]
    }

    onboarding_wizard = {
      enabled = true
      steps = {
        welcome          = { enabled = true, title = "Hello" }
        customize        = { enabled = true }
        extension        = { enabled = true }
        import           = { enabled = false }
        mobile           = { enabled = true }
        password_manager = { enabled = true }
        policy           = { enabled = true }
        restriction      = { enabled = true }
      }
    }

    page_translation_google_translate = { action = "alwaysOfferTranslation" }
    profile_sync                      = { mode = "enabled", sync_mode = "syncEverything" }
    proxy_auto_configuration_pac_file = { mode = "noPacFile" }

    request_desktop_mobile_site = {
      rules = [{ domain = "legacy.example.com", mode = "desktop" }]
    }

    search_engine_content_filtering = {
      action  = "enable"
      engines = [{ name = "Google" }]
    }

    search_suggestions = { action = "enable" }

    sidebar = {
      action    = "enable"
      shortcuts = [{ name = "Docs", url = "https://docs.example.com", open_in_sideview = true }]
    }

    suggest_default_browser = { action = "suggest" }
    theme_color             = { mode = "custom", color = "#334E68" }
    traffic_flow            = { action = "allTraffic" }
  }
}
`, name, userID)
}

// eula is set disabled: enabling it needs an uploaded EULA asset. Then removed.
func TestAccCustomizationRule_eula(t *testing.T) {
	name := acctest.RandName()

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheck(t) },
		ProtoV6ProviderFactories: acctest.ProviderFactories,
		CheckDestroy:             checkDestroy(t),
		Steps: []resource.TestStep{
			{
				Config: configControls(name, `
    eula = { enabled = false }
`),
				ConfigStateChecks: []statecheck.StateCheck{
					check("controls.eula.enabled", knownvalue.Bool(false)),
				},
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
			{
				Config: configControls(name, `
    incognito = { action = "block" }
`),
				ConfigStateChecks: []statecheck.StateCheck{
					check("controls.eula", knownvalue.Null()),
				},
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
			{
				ResourceName:      "prismabrowser_customization_rule.test",
				ImportState:       true,
				ImportStateVerify: true,
			},
		},
	})
}

func TestAccCustomizationRule_networkErrorPopover(t *testing.T) {
	name := acctest.RandName()

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheck(t) },
		ProtoV6ProviderFactories: acctest.ProviderFactories,
		CheckDestroy:             checkDestroy(t),
		Steps: []resource.TestStep{
			{
				Config: configControls(name, `
    network_error_popover = { action = "enable" }
`),
				ConfigStateChecks: []statecheck.StateCheck{
					check("controls.network_error_popover.action", knownvalue.StringExact("enable")),
				},
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
			{
				Config: configControls(name, `
    network_error_popover = { action = "disable" }
`),
				ConfigStateChecks: []statecheck.StateCheck{
					check("controls.network_error_popover.action", knownvalue.StringExact("disable")),
				},
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
			{
				ResourceName:      "prismabrowser_customization_rule.test",
				ImportState:       true,
				ImportStateVerify: true,
			},
		},
	})
}

// One web app, then an empty list.
func TestAccCustomizationRule_webAppForceList(t *testing.T) {
	name := acctest.RandName()

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheck(t) },
		ProtoV6ProviderFactories: acctest.ProviderFactories,
		CheckDestroy:             checkDestroy(t),
		Steps: []resource.TestStep{
			{
				Config: configControls(name, `
    web_app_force_list = {
      web_apps = [{
        url                     = "https://app.example.com/"
        launch_container        = "window"
        create_desktop_shortcut = true
        install_as_shortcut     = false
        web_app_icon = {
          icon_url  = "https://app.example.com/icon.png"
          icon_hash = "0000000000000000000000000000000000000000000000000000000000000000"
        }
      }]
    }
`),
				ConfigStateChecks: []statecheck.StateCheck{
					check("controls.web_app_force_list.web_apps", knownvalue.ListExact([]knownvalue.Check{
						knownvalue.ObjectPartial(map[string]knownvalue.Check{
							"url":                     knownvalue.StringExact("https://app.example.com/"),
							"launch_container":        knownvalue.StringExact("window"),
							"create_desktop_shortcut": knownvalue.Bool(true),
							"install_as_shortcut":     knownvalue.Bool(false),
							"web_app_icon": knownvalue.ObjectPartial(map[string]knownvalue.Check{
								"icon_url":        knownvalue.StringExact("https://app.example.com/icon.png"),
								"web_app_icon_id": knownvalue.Null(),
							}),
						}),
					})),
				},
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
			{
				Config: configControls(name, `
    web_app_force_list = { web_apps = [] }
`),
				ConfigStateChecks: []statecheck.StateCheck{
					check("controls.web_app_force_list.web_apps", knownvalue.ListSizeExact(0)),
				},
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
			{
				ResourceName:      "prismabrowser_customization_rule.test",
				ImportState:       true,
				ImportStateVerify: true,
			},
		},
	})
}

// A message with push_message, then admin_messages removed.
func TestAccCustomizationRule_adminMessagesPushMessage(t *testing.T) {
	name := acctest.RandName()

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheck(t) },
		ProtoV6ProviderFactories: acctest.ProviderFactories,
		CheckDestroy:             checkDestroy(t),
		Steps: []resource.TestStep{
			{
				Config: configControls(name, `
    admin_messages = {
      mode     = "enabled"
      messages = [{ title = "Hello", description = "Welcome", push_message = true }]
    }
`),
				ConfigStateChecks: []statecheck.StateCheck{
					check("controls.admin_messages.messages", knownvalue.ListExact([]knownvalue.Check{
						knownvalue.ObjectPartial(map[string]knownvalue.Check{"push_message": knownvalue.Bool(true)}),
					})),
				},
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
			{
				Config: configControls(name, `
    incognito = { action = "block" }
`),
				ConfigStateChecks: []statecheck.StateCheck{
					check("controls.admin_messages", knownvalue.Null()),
				},
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
			{
				ResourceName:      "prismabrowser_customization_rule.test",
				ImportState:       true,
				ImportStateVerify: true,
			},
		},
	})
}

func configControls(name, controls string) string {
	return fmt.Sprintf(`
resource "prismabrowser_customization_rule" "test" {
  name = %[1]q
  mode = "disabled"

  controls = {%[2]s  }
}
`, name, controls)
}
