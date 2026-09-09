// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

// Acceptance tests live in the external test package so they can use
// internal/core/acctest, which imports the provider registry. Keeping them here
// rather than in package usergroup is what avoids an import cycle.
package usergroup_test

import (
	"context"
	"fmt"
	"testing"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/client"
	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/core/acctest"
	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/resources/usergroup"
)

const address = "pb_user_group.test"

// TestAccUserGroup runs the standard matrix: lifecycle, import, removal, drift
// and disappears. What each case is for is documented on acctest.Resource — they
// are bugs this provider has shipped, not a generic checklist.
func TestAccUserGroup(t *testing.T) {
	t.Fatal("TODO: fill in the configurations below, then delete this line")

	acctest.Resource{
		Address:  address,
		TypeName: "pb_user_group",

		Basic:   configBasic,
		Updated: configUpdated,
		// Minimal is Basic without the clearable optional attributes. Leave nil
		// if there are none — the removal case then skips.
		Minimal: configMinimal,

		// TODO: assert the interesting attributes after each configuration,
		// with statecheck.ExpectKnownValue.

		// TODO: list attributes an import cannot recover, each with a comment
		// saying why. Usually the ones the API accepts and never returns.
		ImportIgnores: nil,

		Exists: exists,
		Delete: deleteOne,
		Drift:  drift,

		// TODO: policy rules must leave this false — creating them concurrently
		// in one tenant makes the API fail with INTERNAL_ERROR (KNOWN_ISSUES #1).
		Concurrent: false,
	}.Run(t)
}

// Out-of-band operations. They go through the resource's own API client, so a
// broken client fails these too rather than hiding behind a second
// implementation.

func exists(ctx context.Context, c *client.Client, id string) error {
	_, err := usergroup.NewAPI(c).Read(ctx, id)
	return err
}

func deleteOne(ctx context.Context, c *client.Client, id string) error {
	return usergroup.NewAPI(c).Delete(ctx, id)
}

// drift changes the object behind Terraform's back so the next plan has
// something to correct. PUT is a full replacement, so resend the whole body with
// one field altered.
func drift(ctx context.Context, c *client.Client, id string) error {
	api := usergroup.NewAPI(c)
	got, err := api.Read(ctx, id)
	if err != nil {
		return fmt.Errorf("reading before drift: %w", err)
	}
	// TODO: alter something the configuration pins, so the plan must put it back.
	return api.Update(ctx, id, usergroup.Body{Name: got.Name})
}

func configBasic(name string) string {
	return fmt.Sprintf(`
resource "pb_user_group" "test" {
  name = %[1]q
  # TODO: every optional attribute the matrix exercises, set to a value.
}
`, name)
}

// configUpdated changes every mutable attribute of configBasic in place. It must
// not change anything that forces replacement.
func configUpdated(name string) string {
	return fmt.Sprintf(`
resource "pb_user_group" "test" {
  name = %[1]q
  # TODO: changed values.
}
`, name)
}

// configMinimal is configBasic with the clearable optional attributes removed.
// The removal case requires them to actually clear.
func configMinimal(name string) string {
	return fmt.Sprintf(`
resource "pb_user_group" "test" {
  name = %[1]q
}
`, name)
}
