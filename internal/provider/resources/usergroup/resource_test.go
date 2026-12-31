// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

// Acceptance tests live in the external test package so they can use
// internal/provider/acctest, which imports the provider registry. Keeping them here
// rather than in package usergroup is what avoids an import cycle.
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
package usergroup_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	acctestrand "github.com/hashicorp/terraform-plugin-testing/helper/acctest"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/knownvalue"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
	"github.com/hashicorp/terraform-plugin-testing/statecheck"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
	"github.com/hashicorp/terraform-plugin-testing/tfjsonpath"

	"github.com/PaloAltoNetworks/terraform-provider-prismabrowser/internal/provider/acctest"
	"github.com/PaloAltoNetworks/terraform-provider-prismabrowser/internal/provider/client"
	"github.com/PaloAltoNetworks/terraform-provider-prismabrowser/internal/provider/resources/usergroup"
)

const (
	address  = "prismabrowser_user_group.test"
	typeName = "prismabrowser_user_group"
)

// CRUD walks the full cycle: create, read, update, read, delete, read.
//
// Only create and update are steps in the ordinary sense. Each read is the
// refresh Terraform runs after an apply, asserted as an empty plan — a resource
// whose Optional+Computed attributes go unknown on every plan never converges
// (the plan settles only via the plan modifier). Delete and the read after it
// are the framework's teardown
// and checkDestroy, which asks the API directly whether the object survived.
func TestAccUserGroup_CRUD(t *testing.T) {
	ids := userIDs(t, 3)
	name := acctest.RandName()

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheck(t) },
		ProtoV6ProviderFactories: acctest.ProviderFactories,
		CheckDestroy:             checkDestroy(t),
		Steps: []resource.TestStep{
			// create with two members, read.
			{
				Config: configMembers(name, ids[0], ids[1]),
				ConfigStateChecks: []statecheck.StateCheck{
					check("id", knownvalue.NotNull()),
					check("name", knownvalue.StringExact(name)),
					check("user_ids", members(ids[0], ids[1])),
				},
				// PostApplyPostRefresh, not PostApply: the refresh half is what
				// catches a Read reporting the server's value differently from
				// the way the plan expressed it.
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
			// add one member and remove another in the same update, read. An
			// update and not a replacement.
			{
				Config: configMembers(name, ids[1], ids[2]),
				ConfigStateChecks: []statecheck.StateCheck{
					check("name", knownvalue.StringExact(name)),
					check("user_ids", members(ids[1], ids[2])),
				},
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply:             []plancheck.PlanCheck{plancheck.ExpectResourceAction(address, plancheck.ResourceActionUpdate)},
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
			// remove down to a single member, read.
			{
				Config: configMembers(name, ids[2]),
				ConfigStateChecks: []statecheck.StateCheck{
					check("user_ids", members(ids[2])),
				},
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply:             []plancheck.PlanCheck{plancheck.ExpectResourceAction(address, plancheck.ResourceActionUpdate)},
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
			// swap the only member in one apply, read.
			{
				Config: configMembers(name, ids[0]),
				ConfigStateChecks: []statecheck.StateCheck{
					check("user_ids", members(ids[0])),
				},
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
		},
	})
}

// An omitted user_ids is a valid empty group. It must be an empty set in state, or the
// plan never converges, and filling it in later must be an update.
func TestAccUserGroup_empty(t *testing.T) {
	ids := userIDs(t, 1)
	name := acctest.RandName()

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheck(t) },
		ProtoV6ProviderFactories: acctest.ProviderFactories,
		CheckDestroy:             checkDestroy(t),
		Steps: []resource.TestStep{
			{
				Config: configMembers(name),
				ConfigStateChecks: []statecheck.StateCheck{
					check("user_ids", knownvalue.SetSizeExact(0)),
				},
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
			{
				Config: configMembers(name, ids[0]),
				ConfigStateChecks: []statecheck.StateCheck{
					check("user_ids", members(ids[0])),
				},
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply:             []plancheck.PlanCheck{plancheck.ExpectResourceAction(address, plancheck.ResourceActionUpdate)},
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
		},
	})
}

// A rename is an in-place update that keeps the group id.
func TestAccUserGroup_rename(t *testing.T) {
	name := acctest.RandName()
	var id string

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheck(t) },
		ProtoV6ProviderFactories: acctest.ProviderFactories,
		CheckDestroy:             checkDestroy(t),
		Steps: []resource.TestStep{
			{
				Config: configMembers(name),
				Check:  resource.TestCheckResourceAttrWith(address, "id", func(v string) error { id = v; return nil }),
			},
			{
				Config: configMembers(name + "-renamed"),
				ConfigStateChecks: []statecheck.StateCheck{
					check("name", knownvalue.StringExact(name+"-renamed")),
				},
				Check: resource.TestCheckResourceAttrWith(address, "id", func(v string) error {
					if v != id {
						return fmt.Errorf("id changed from %s to %s, want an in-place rename", id, v)
					}
					return nil
				}),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply:             []plancheck.PlanCheck{plancheck.ExpectResourceAction(address, plancheck.ResourceActionUpdate)},
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
		},
	})
}

// Removing the last member is valid: the group stays, with no members.
func TestAccUserGroup_emptying(t *testing.T) {
	ids := userIDs(t, 1)
	name := acctest.RandName()

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheck(t) },
		ProtoV6ProviderFactories: acctest.ProviderFactories,
		CheckDestroy:             checkDestroy(t),
		Steps: []resource.TestStep{
			{Config: configMembers(name, ids[0])},
			{
				Config: configMembers(name),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
		},
	})
}

// A member id taken from another resource is unknown at plan time when that
// resource changes. The plan must accept it and the apply must resolve it.
func TestAccUserGroup_unknownMemberAtPlan(t *testing.T) {
	ids := userIDs(t, 2)
	name := acctest.RandName()

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheck(t) },
		ProtoV6ProviderFactories: acctest.ProviderFactories,
		CheckDestroy:             checkDestroy(t),
		Steps: []resource.TestStep{
			{
				Config: configMemberFromResource(name, ids[0]),
				ConfigStateChecks: []statecheck.StateCheck{
					check("user_ids", members(ids[0])),
				},
			},
			{
				Config: configMemberFromResource(name, ids[1]),
				ConfigStateChecks: []statecheck.StateCheck{
					check("user_ids", members(ids[1])),
				},
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply:             []plancheck.PlanCheck{plancheck.ExpectResourceAction(address, plancheck.ResourceActionUpdate)},
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
		},
	})
}

// A name unknown at plan time must still resolve to an in-place rename at apply.
func TestAccUserGroup_unknownNameResolvesToRename(t *testing.T) {
	name := acctest.RandName()

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheck(t) },
		ProtoV6ProviderFactories: acctest.ProviderFactories,
		CheckDestroy:             checkDestroy(t),
		Steps: []resource.TestStep{
			{Config: configNameFromResource(name)},
			{
				Config: configNameFromResource(name + "-renamed"),
				ConfigStateChecks: []statecheck.StateCheck{
					check("name", knownvalue.StringExact(name+"-renamed")),
				},
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
		},
	})
}

// Import must reproduce the whole state: the API echoes every attribute it accepts.
func TestAccUserGroup_import(t *testing.T) {
	ids := userIDs(t, 2)
	name := acctest.RandName()

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheck(t) },
		ProtoV6ProviderFactories: acctest.ProviderFactories,
		CheckDestroy:             checkDestroy(t),
		Steps: []resource.TestStep{
			{Config: configMembers(name, ids[0], ids[1])},
			{
				ResourceName:      address,
				ImportState:       true,
				ImportStateVerify: true,
			},
		},
	})
}

// An empty group has no member list on the API side; import must read user_ids as an empty set,
// the same as a created group whose user_ids was omitted.
func TestAccUserGroup_importEmpty(t *testing.T) {
	name := acctest.RandName()

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheck(t) },
		ProtoV6ProviderFactories: acctest.ProviderFactories,
		CheckDestroy:             checkDestroy(t),
		Steps: []resource.TestStep{
			{Config: configMembers(name)},
			{
				ResourceName:      address,
				ImportState:       true,
				ImportStateVerify: true,
			},
		},
	})
}

// Importing an id that does not exist must fail, not create an empty state.
func TestAccUserGroup_importNotFound(t *testing.T) {
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheck(t) },
		ProtoV6ProviderFactories: acctest.ProviderFactories,
		CheckDestroy:             checkDestroy(t),
		Steps: []resource.TestStep{
			{
				Config:        configMembers(acctest.RandName()),
				ResourceName:  address,
				ImportState:   true,
				ImportStateId: randomID(),
				ExpectError:   regexp.MustCompile(`non-existent remote object`),
			},
		},
	})
}

// An imported empty group has user_ids as an empty set, so a config that says user_ids = []
// must plan nothing.
func TestAccUserGroup_importEmptyThenEmptyList(t *testing.T) {
	name := acctest.RandName()
	var id string

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheck(t) },
		ProtoV6ProviderFactories: acctest.ProviderFactories,
		CheckDestroy:             checkDestroy(t),
		Steps: []resource.TestStep{
			{
				PreConfig: func() {
					c := acctest.APIClient(t)
					created, err := usergroup.NewAPI(c).Create(context.Background(), usergroup.Body{Name: name, UserIds: []string{}})
					if err != nil {
						t.Fatalf("creating %s out of band: %v", typeName, err)
					}
					id = created
					t.Cleanup(func() { _ = deleteOne(context.Background(), c, created) })
				},
				Config:             configEmptyList(name),
				ResourceName:       address,
				ImportState:        true,
				ImportStateIdFunc:  func(*terraform.State) (string, error) { return id, nil },
				ImportStatePersist: true,
			},
			{
				Config: configEmptyList(name),
				ConfigStateChecks: []statecheck.StateCheck{
					check("user_ids", knownvalue.SetSizeExact(0)),
				},
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply:             []plancheck.PlanCheck{plancheck.ExpectResourceAction(address, plancheck.ResourceActionNoop)},
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
		},
	})
}

// Drift changes members out of band; the next plan must propose an Update, not an empty plan.
func TestAccUserGroup_drift(t *testing.T) {
	ids := userIDs(t, 2)
	name := acctest.RandName()
	var id string

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheck(t) },
		ProtoV6ProviderFactories: acctest.ProviderFactories,
		CheckDestroy:             checkDestroy(t),
		Steps: []resource.TestStep{
			{
				Config: configMembers(name, ids[0], ids[1]),
				Check:  captureID(&id),
			},
			{
				PreConfig: func() {
					if id == "" {
						t.Fatal("drift: no id captured from the previous step")
					}
					if err := drift(context.Background(), acctest.APIClient(t), id, ids[1]); err != nil {
						t.Fatalf("drift: mutating %s (%s) out of band: %v", typeName, id, err)
					}
				},
				Config: configMembers(name, ids[0], ids[1]),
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
func TestAccUserGroup_disappears(t *testing.T) {
	name := acctest.RandName()

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheck(t) },
		ProtoV6ProviderFactories: acctest.ProviderFactories,
		CheckDestroy:             checkDestroy(t),
		Steps: []resource.TestStep{
			{
				Config: configMembers(name),
				Check:  deleteOutOfBand(t),
				// The object is gone by the time the plan runs, so Terraform
				// proposes recreating it.
				ExpectNonEmptyPlan: true,
			},
		},
	})
}

func check(attribute string, want knownvalue.Check) statecheck.StateCheck {
	return statecheck.ExpectKnownValue(address, tfjsonpath.New(attribute), want)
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
	_, err := usergroup.NewAPI(c).Read(ctx, id)
	return err
}

func deleteOne(ctx context.Context, c *client.Client, id string) error {
	return usergroup.NewAPI(c).Delete(ctx, id)
}

// drift removes one member behind Terraform's back, so the next plan has to put
// it back. The group keeps its other member.
func drift(ctx context.Context, c *client.Client, id, member string) error {
	api := usergroup.NewAPI(c)
	body := usergroup.UpdateBody{Users: []usergroup.MemberChange{{UserId: member, Action: usergroup.ActionRemove}}}
	if err := api.Update(ctx, id, body); err != nil {
		return err
	}

	got, err := api.Read(ctx, id)
	if err != nil {
		return fmt.Errorf("reading after drift: %w", err)
	}
	if slices.Contains(got.UserIds, member) {
		return fmt.Errorf("member %s is still in the group after removing it", member)
	}
	return nil
}

// userIDs returns n real user ids from the tenant. The API validates them, so
// they cannot be invented. The test skips when fewer are provided.
func userIDs(t *testing.T, n int) []string {
	t.Helper()

	var ids []string
	for _, id := range strings.Split(os.Getenv(acctest.EnvUserIDs), ",") {
		if id = strings.TrimSpace(id); id != "" {
			ids = append(ids, id)
		}
	}
	if len(ids) < n {
		t.Skipf("%s needs at least %d user ids — skipping acceptance test", acctest.EnvUserIDs, n)
	}
	return ids[:n]
}

// members is the exact set of ids, in no particular order.
func members(ids ...string) knownvalue.Check {
	checks := make([]knownvalue.Check, len(ids))
	for i, id := range ids {
		checks[i] = knownvalue.StringExact(id)
	}
	return knownvalue.SetExact(checks)
}

// configMembers is a group with the given members. With none it omits user_ids,
// which is how a practitioner writes an empty group.
func configMembers(name string, ids ...string) string {
	if len(ids) == 0 {
		return fmt.Sprintf(`
resource "prismabrowser_user_group" "test" {
  name = %[1]q
}
`, name)
	}
	quoted := make([]string, len(ids))
	for i, id := range ids {
		quoted[i] = strconv.Quote(id)
	}
	return fmt.Sprintf(`
resource "prismabrowser_user_group" "test" {
  name     = %[1]q
  user_ids = [%[2]s]
}
`, name, strings.Join(quoted, ", "))
}

func configEmptyList(name string) string {
	return fmt.Sprintf(`
resource "prismabrowser_user_group" "test" {
  name     = %[1]q
  user_ids = []
}
`, name)
}

// randomID is a well-formed id no group has.
// randomID returns a well-formed group id that does not exist. A malformed id
// is not the case under test: the API answers 500 for it instead of 404.
func randomID() string {
	return "0UG0" + acctestrand.RandStringFromCharSet(25, "0123456789ABCDEFGHJKMNPQRSTVWXYZ")
}

func configMemberFromResource(name, id string) string {
	return fmt.Sprintf(`
resource "terraform_data" "member" {
  input = %[2]q
}

resource "prismabrowser_user_group" "test" {
  name     = %[1]q
  user_ids = [terraform_data.member.output]
}
`, name, id)
}

func configNameFromResource(name string) string {
	return fmt.Sprintf(`
resource "terraform_data" "name" {
  input = %[1]q
}

resource "prismabrowser_user_group" "test" {
  name = terraform_data.name.output
}
`, name)
}
