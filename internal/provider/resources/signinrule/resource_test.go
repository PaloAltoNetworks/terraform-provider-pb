// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

// Acceptance tests live in the external test package so they can use
// internal/provider/acctest, which imports the provider registry.
//
// The four standard tests — CRUD, import, drift, disappears — are not a generic
// checklist. Each is a bug this provider has shipped; the comment on each says
// which.
//
// They use resource.Test rather than resource.ParallelTest: creating policy
// rules concurrently in one tenant makes the API fail with INTERNAL_ERROR.
package signinrule_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/knownvalue"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
	"github.com/hashicorp/terraform-plugin-testing/statecheck"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
	"github.com/hashicorp/terraform-plugin-testing/tfjsonpath"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/provider/acctest"
	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/provider/client"
	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/provider/resources/signinrule"
)

const (
	address  = "pb_sign_in_rule.test"
	typeName = "pb_sign_in_rule"
)

// CRUD walks the full cycle: create, read, update, read, delete, read.
//
// Only create and update are steps in the ordinary sense. Each read is the
// refresh Terraform runs after an apply, asserted as an empty plan — a resource
// whose Optional+Computed attributes go unknown on every plan never converges
// (the plan settles only via the plan modifier). Delete and the read after it
// are the framework's teardown
// and checkDestroy, which asks the API directly whether the rule survived.
func TestAccSignInRule_CRUD(t *testing.T) {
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
					check("name", knownvalue.NotNull()),
					check("mode", knownvalue.StringExact("active")),
					check("action", knownvalue.StringExact("block")),
					check("description", knownvalue.StringExact("first")),
				},
				// PostApplyPostRefresh, not PostApply: the refresh half is what
				// catches a Read reporting the server's value differently from
				// the way the plan expressed it.
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
			// update, read. An update and not a replacement: a silent
			// replacement loses the rule's position in the policy.
			{
				Config: configUpdated(name),
				ConfigStateChecks: []statecheck.StateCheck{
					check("mode", knownvalue.StringExact("disabled")),
					check("action", knownvalue.StringExact("prompt")),
					check("description", knownvalue.StringExact("second")),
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
// prior state, so it must be declared rather than quietly diverging (#7). The
// ignore list is declared next to the resource, so the reason lives with the
// code that causes it.
func TestAccSignInRule_import(t *testing.T) {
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
				ImportStateVerifyIgnore: signinrule.ImportIgnores(),
			},
		},
	})
}

// Name limits are in characters, as the API counts them, not bytes (TW-58490).
// A 300-character name padded with "é" is about 570 bytes: the API stores it,
// and the byte-counting validators used to reject it on create and on import.
// The tf-acc-test prefix is kept so the sweeper still finds it.
func TestAccSignInRule_multibyteName(t *testing.T) {
	prefix := acctest.RandName() + "-"
	name := prefix + strings.Repeat("é", 300-utf8.RuneCountInString(prefix))

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheck(t) },
		ProtoV6ProviderFactories: acctest.ProviderFactories,
		CheckDestroy:             checkDestroy(t),
		Steps: []resource.TestStep{
			{
				Config: configBasic(name),
				ConfigStateChecks: []statecheck.StateCheck{
					check("name", knownvalue.StringExact(name)),
				},
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
			{
				ResourceName:            address,
				ImportState:             true,
				ImportStateVerify:       true,
				ImportStateVerifyIgnore: signinrule.ImportIgnores(),
			},
		},
	})
}

// Drift mutates the rule out of band; the next plan must propose putting it
// back. A Read that folds the response into prior state too generously reports
// no drift at all (#4). The assertion is ExpectResourceAction(Update) rather
// than a non-empty plan: if Read missed the change the plan is empty, and this
// says so.
func TestAccSignInRule_drift(t *testing.T) {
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

// Disappears deletes the rule out of band; the next plan must propose
// recreating it rather than erroring.
func TestAccSignInRule_disappears(t *testing.T) {
	name := acctest.RandName()

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheck(t) },
		ProtoV6ProviderFactories: acctest.ProviderFactories,
		CheckDestroy:             checkDestroy(t),
		Steps: []resource.TestStep{
			{
				Config: configBasic(name),
				Check:  deleteOutOfBand(t),
				// The rule is gone by the time the plan runs, so Terraform
				// proposes recreating it.
				ExpectNonEmptyPlan: true,
			},
		},
	})
}

// TestAccSignInRule_scope exercises all five scope dimensions with real values.
// It is outside the standard set: scope is specific to the policy families.
func TestAccSignInRule_scope(t *testing.T) {
	name := acctest.RandName()

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheck(t) },
		ProtoV6ProviderFactories: acctest.ProviderFactories,
		CheckDestroy:             checkDestroy(t),
		Steps: []resource.TestStep{
			{
				Config: configScope(name),
				ConfigStateChecks: []statecheck.StateCheck{
					checkPath(tfjsonpath.New("scope").AtMapKey("private_ips").AtMapKey("private_ips"),
						knownvalue.ListExact([]knownvalue.Check{knownvalue.StringExact("10.0.0.0/8")})),
					checkPath(tfjsonpath.New("scope").AtMapKey("public_ips").AtMapKey("public_ips"),
						knownvalue.ListExact([]knownvalue.Check{knownvalue.StringExact("203.0.113.0/24")})),
					checkPath(tfjsonpath.New("scope").AtMapKey("users").AtMapKey("is_any"),
						knownvalue.Bool(true)),
					checkPath(tfjsonpath.New("scope").AtMapKey("device_groups").AtMapKey("is_any"),
						knownvalue.Bool(true)),
					checkPath(tfjsonpath.New("scope").AtMapKey("locations").AtMapKey("is_any"),
						knownvalue.Bool(true)),
				},
			},
		},
	})
}

func check(attribute string, want knownvalue.Check) statecheck.StateCheck {
	return statecheck.ExpectKnownValue(address, tfjsonpath.New(attribute), want)
}

func checkPath(p tfjsonpath.Path, want knownvalue.Check) statecheck.StateCheck {
	return statecheck.ExpectKnownValue(address, p, want)
}

// captureID records the rule id from state so a later step can reach the rule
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
		if err := deleteRule(context.Background(), acctest.APIClient(t), id); err != nil {
			return fmt.Errorf("deleting %s (%s) out of band: %w", typeName, id, err)
		}
		return nil
	}
}

// checkDestroy fails if any rule of this type survived the test. It runs on
// every case, so a leaked rule fails the suite rather than the next run. The
// client is built lazily: a test that skipped never asks for a token.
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
	_, err := signinrule.NewAPI(c).Read(ctx, id)
	return err
}

func deleteRule(ctx context.Context, c *client.Client, id string) error {
	return signinrule.NewAPI(c).Delete(ctx, id)
}

// drift changes the rule behind Terraform's back. PUT is a full replacement, so
// the whole body is resent with one field altered.
func drift(ctx context.Context, c *client.Client, id string) error {
	api := signinrule.NewAPI(c)
	got, err := api.Read(ctx, id)
	if err != nil {
		return fmt.Errorf("reading before drift: %w", err)
	}
	changed := "changed out of band"
	return api.Update(ctx, id, signinrule.Body{
		Name:        got.Name,
		Mode:        got.Mode,
		Action:      got.Action,
		Description: &changed,
	})
}

func configBasic(name string) string {
	return fmt.Sprintf(`
resource "pb_sign_in_rule" "test" {
  name        = %[1]q
  mode        = "active"
  action      = "block"
  description = "first"

  scope = {
    users = { is_any = true }
  }
}
`, name)
}

func configUpdated(name string) string {
	return fmt.Sprintf(`
resource "pb_sign_in_rule" "test" {
  name        = %[1]q
  mode        = "disabled"
  action      = "prompt"
  description = "second"

  scope = {
    users = { is_any = true }
  }
}
`, name)
}

// The server sorts every scope collection it returns: these are sent
// reverse-alphabetical and read back ascending. As lists that was a different
// value — the apply failed its consistency check and the refresh never
// converged, which core.PreserveOrder existed to paper over. As sets there is
// no order to disagree about, so the apply settles and the plan is empty.
func TestAccSignInRule_scopeOrderIndependent(t *testing.T) {
	name := acctest.RandName()

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheck(t) },
		ProtoV6ProviderFactories: acctest.ProviderFactories,
		CheckDestroy:             checkDestroy(t),
		Steps: []resource.TestStep{
			{
				Config: configScopeUnsorted(name),
				ConfigStateChecks: []statecheck.StateCheck{
					checkPath(tfjsonpath.New("scope").AtMapKey("locations").AtMapKey("locations"),
						knownvalue.SetExact([]knownvalue.Check{
							knownvalue.StringExact("AF"),
							knownvalue.StringExact("BR"),
							knownvalue.StringExact("MX"),
							knownvalue.StringExact("US"),
							knownvalue.StringExact("ZW"),
						})),
					checkPath(tfjsonpath.New("scope").AtMapKey("public_ips").AtMapKey("public_ips"),
						knownvalue.SetExact([]knownvalue.Check{
							knownvalue.StringExact("8.8.8.0/24"),
							knownvalue.StringExact("203.0.113.0/24"),
						})),
				},
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
			// Re-applying the same configuration must stay empty: this is the
			// step that used to loop, with each plan putting the order back.
			{
				Config:   configScopeUnsorted(name),
				PlanOnly: true,
			},
		},
	})
}

// The API normalizes a bare address to its single-host block: "203.0.113.7" reads
// back as "203.0.113.7/32". The scope IP sets compare as CIDR blocks, so the
// configured form stays in state and the apply passes its consistency check.
func TestAccSignInRule_scopeBareIP(t *testing.T) {
	name := acctest.RandName()

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheck(t) },
		ProtoV6ProviderFactories: acctest.ProviderFactories,
		CheckDestroy:             checkDestroy(t),
		Steps: []resource.TestStep{
			{
				Config: configScopeBareIP(name),
				ConfigStateChecks: []statecheck.StateCheck{
					checkPath(tfjsonpath.New("scope").AtMapKey("public_ips").AtMapKey("public_ips"),
						knownvalue.SetExact([]knownvalue.Check{
							knownvalue.StringExact("203.0.113.7"),
							knownvalue.StringExact("8.8.8.0/24"),
						})),
					checkPath(tfjsonpath.New("scope").AtMapKey("private_ips").AtMapKey("private_ips"),
						knownvalue.SetExact([]knownvalue.Check{
							knownvalue.StringExact("10.1.2.3"),
						})),
				},
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
			{
				Config:   configScopeBareIP(name),
				PlanOnly: true,
			},
		},
	})
}

func configScopeBareIP(name string) string {
	return fmt.Sprintf(`
resource "pb_sign_in_rule" "test" {
  name   = %[1]q
  mode   = "active"
  action = "block"

  scope = {
    private_ips = { private_ips = ["10.1.2.3"] }
    public_ips  = { public_ips = ["203.0.113.7", "8.8.8.0/24"] }
  }
}
`, name)
}

func configScopeUnsorted(name string) string {
	return fmt.Sprintf(`
resource "pb_sign_in_rule" "test" {
  name   = %[1]q
  mode   = "active"
  action = "block"

  scope = {
    users         = { is_any = true }
    device_groups = { is_any = true }
    locations     = { locations = ["ZW", "US", "AF", "MX", "BR"] }
    public_ips    = { public_ips = ["203.0.113.0/24", "8.8.8.0/24"] }
  }
}
`, name)
}

func configScope(name string) string {
	return fmt.Sprintf(`
resource "pb_sign_in_rule" "test" {
  name   = %[1]q
  mode   = "active"
  action = "block"

  scope = {
    users         = { is_any = true }
    device_groups = { is_any = true }
    locations     = { is_any = true }
    private_ips   = { private_ips = ["10.0.0.0/8"] }
    public_ips    = { public_ips = ["203.0.113.0/24"] }
  }
}
`, name)
}
