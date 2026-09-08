// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

// Acceptance tests live in the external test package so they can use
// internal/core/acctest, which imports the provider registry.
package signinrule_test

import (
	"context"
	"fmt"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/knownvalue"
	"github.com/hashicorp/terraform-plugin-testing/statecheck"
	"github.com/hashicorp/terraform-plugin-testing/tfjsonpath"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/client"
	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/core/acctest"
	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/resources/signinrule"
)

const address = "pb_sign_in_rule.test"

// TestAccSignInRule runs the standard matrix: lifecycle, import, removal, drift
// and disappears. What each case is for is documented on acctest.Resource.
func TestAccSignInRule(t *testing.T) {
	acctest.Resource{
		Address:  address,
		TypeName: "pb_sign_in_rule",

		Basic:   configBasic,
		Updated: configUpdated,
		Minimal: configMinimal,

		AfterBasic: []statecheck.StateCheck{
			check("name", knownvalue.NotNull()),
			check("mode", knownvalue.StringExact("active")),
			check("action", knownvalue.StringExact("block")),
			check("description", knownvalue.StringExact("first")),
			// Server-assigned, and the observable result of positioning.
			check("priority", knownvalue.NotNull()),
			// Not configured and never returned: it must be null, not unknown.
			checkPath(tfjsonpath.New("positioning").AtMapKey("target").AtMapKey("anchor"),
				knownvalue.Null()),
			// A rule created at the top of the policy is in no section.
			check("section", knownvalue.Null()),
		},
		AfterUpdated: []statecheck.StateCheck{
			check("mode", knownvalue.StringExact("disabled")),
			check("action", knownvalue.StringExact("prompt")),
			check("description", knownvalue.StringExact("second")),
		},
		AfterMinimal: []statecheck.StateCheck{
			// The removal case's point: description is Optional-only, so a null
			// config clears it, and the API's "" normalises back to null.
			check("description", knownvalue.Null()),
		},

		// positioning is write-only — the API accepts it and never returns it,
		// so an import has nothing to recover it from. priority, which is what
		// the positioning produced, does import correctly.
		ImportIgnores: []string{"positioning"},

		Exists: exists,
		Delete: deleteRule,
		Drift:  drift,

		// Creating policy rules concurrently in one tenant makes the API fail
		// with INTERNAL_ERROR; see KNOWN_ISSUES.md #1.
		Concurrent: false,
	}.Run(t)
}

// TestAccSignInRule_scope exercises all five scope dimensions with real values.
// It is outside the matrix because scope is specific to the policy families.
func TestAccSignInRule_scope(t *testing.T) {
	name := acctest.RandName()

	acctest.Resource{
		Address:  address,
		TypeName: "pb_sign_in_rule",
		Basic:    func(string) string { return configScope(name) },
		Updated:  func(string) string { return configScope(name) },
		Exists:   exists,
		Delete:   deleteRule,
		AfterBasic: []statecheck.StateCheck{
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
	}.Run(t)
}

func check(attribute string, want knownvalue.Check) statecheck.StateCheck {
	return statecheck.ExpectKnownValue(address, tfjsonpath.New(attribute), want)
}

func checkPath(p tfjsonpath.Path, want knownvalue.Check) statecheck.StateCheck {
	return statecheck.ExpectKnownValue(address, p, want)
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

  positioning = {
    target = { position = "top" }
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

  positioning = {
    target = { position = "top" }
  }
}
`, name)
}

// configMinimal is configBasic with description removed — the attribute the
// removal case requires to actually clear.
func configMinimal(name string) string {
	return fmt.Sprintf(`
resource "pb_sign_in_rule" "test" {
  name   = %[1]q
  mode   = "active"
  action = "block"

  scope = {
    users = { is_any = true }
  }

  positioning = {
    target = { position = "top" }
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
