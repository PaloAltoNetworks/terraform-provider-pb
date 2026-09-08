// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package acctest

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/knownvalue"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
	"github.com/hashicorp/terraform-plugin-testing/statecheck"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
	"github.com/hashicorp/terraform-plugin-testing/tfjsonpath"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/client"
)

// Resource declares the standard acceptance matrix for one resource. Fill it in,
// call Run, and add resource-specific tests alongside it.
//
// The cases are not a generic checklist — each is a bug this provider has
// actually shipped, recorded in KNOWN_ISSUES.md:
//
//	Lifecycle    create, then a plan that must be empty. A resource whose
//	             Optional+Computed attributes go unknown on every plan never
//	             converges (#2). Also asserts the update happens in place rather
//	             than as a replacement.
//	Import       import and compare. Whatever the API accepts and never echoes
//	             cannot be recovered without prior state, so it must be declared
//	             in ImportIgnores rather than quietly diverging (#7).
//	Removal      drop the optional attributes from configuration and require them
//	             to clear. Optional+Computed silently ignores removal, and an API
//	             that returns "" for unset plans a diff forever (#2, #11).
//	Drift        change the object out of band; the next plan must propose
//	             putting it back. A Read that folds the response into prior state
//	             too generously reports no drift at all (#4).
//	Disappears   delete the object out of band; the next plan must propose
//	             recreating it rather than erroring.
//
// CheckDestroy runs on every case, so a leaked object fails the suite rather
// than the next run.
type Resource struct {
	// Address is the resource address the configurations declare, e.g.
	// "pb_sign_in_rule.test".
	Address string
	// TypeName is the Terraform type, e.g. "pb_sign_in_rule".
	TypeName string

	// Basic is the minimum viable configuration with every optional attribute
	// this matrix exercises set to a value.
	Basic func(name string) string
	// Updated changes every mutable attribute of Basic in place. It must not
	// change anything that forces replacement.
	Updated func(name string) string
	// Minimal is Basic with the clearable optional attributes removed. Leave
	// nil if the resource has none.
	Minimal func(name string) string

	// Checks asserted after each configuration is applied.
	AfterBasic   []statecheck.StateCheck
	AfterUpdated []statecheck.StateCheck
	AfterMinimal []statecheck.StateCheck

	// ImportIgnores names attributes an import cannot recover. Every entry
	// wants a comment saying why; an unexplained one is usually a real bug
	// being suppressed.
	ImportIgnores []string

	// Exists reports whether the object is still present. It must return
	// client.ErrNotFound when it is gone.
	Exists func(ctx context.Context, c *client.Client, id string) error
	// Delete removes the object behind Terraform's back.
	Delete func(ctx context.Context, c *client.Client, id string) error
	// Drift mutates the object behind Terraform's back so the next plan has
	// something to correct. Leave nil to skip the drift case.
	Drift func(ctx context.Context, c *client.Client, id string) error

	// Concurrent allows the cases to run in parallel with each other.
	//
	// Policy rules must leave this false: creating them concurrently in one
	// tenant makes the API fail with INTERNAL_ERROR (KNOWN_ISSUES.md #1).
	Concurrent bool
}

// Run executes the matrix as subtests.
func (r Resource) Run(t *testing.T) {
	r.validate(t)
	t.Run("Lifecycle", r.lifecycle)
	t.Run("Import", r.importState)
	t.Run("Removal", r.removal)
	t.Run("Drift", r.drift)
	t.Run("Disappears", r.disappears)
}

func (r Resource) validate(t *testing.T) {
	t.Helper()
	switch {
	case r.Address == "":
		t.Fatal("testkit.Resource: Address is required")
	case r.TypeName == "":
		t.Fatal("testkit.Resource: TypeName is required")
	case r.Basic == nil:
		t.Fatal("testkit.Resource: Basic is required")
	case r.Updated == nil:
		t.Fatal("testkit.Resource: Updated is required")
	case r.Exists == nil:
		t.Fatal("testkit.Resource: Exists is required (CheckDestroy needs it)")
	case r.Delete == nil:
		t.Fatal("testkit.Resource: Delete is required (the disappears case needs it)")
	}
}

// run dispatches to the parallel or serial harness. Everything else about a case
// is identical, so the choice lives in one place.
func (r Resource) run(t *testing.T, steps []resource.TestStep) {
	t.Helper()
	tc := resource.TestCase{
		PreCheck:                 func() { PreCheck(t) },
		ProtoV6ProviderFactories: ProviderFactories,
		CheckDestroy:             r.checkDestroy,
		Steps:                    steps,
	}
	if r.Concurrent {
		resource.ParallelTest(t, tc)
		return
	}
	resource.Test(t, tc)
}

// settles asserts the plan is empty after apply *and* after the following
// refresh. The refresh half is the one that catches a Read reporting the
// server's value differently from the way the plan expressed it.
func settles() resource.ConfigPlanChecks {
	return resource.ConfigPlanChecks{
		PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
	}
}

// updatesInPlace is settles plus an assertion that this step is an update rather
// than a replacement. A silent replacement destroys and recreates the object,
// which for a policy rule loses its position in the policy.
func updatesInPlace(address string) resource.ConfigPlanChecks {
	return resource.ConfigPlanChecks{
		PreApply: []plancheck.PlanCheck{
			plancheck.ExpectResourceAction(address, plancheck.ResourceActionUpdate),
		},
		PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
	}
}

func (r Resource) lifecycle(t *testing.T) {
	name := RandName()
	basic := append([]statecheck.StateCheck{
		statecheck.ExpectKnownValue(r.Address, tfjsonpath.New("id"), knownvalue.NotNull()),
	}, r.AfterBasic...)

	r.run(t, []resource.TestStep{
		{
			Config:            r.Basic(name),
			ConfigStateChecks: basic,
			ConfigPlanChecks:  settles(),
		},
		{
			Config:            r.Updated(name),
			ConfigStateChecks: r.AfterUpdated,
			ConfigPlanChecks:  updatesInPlace(r.Address),
		},
	})
}

func (r Resource) importState(t *testing.T) {
	name := RandName()
	r.run(t, []resource.TestStep{
		{Config: r.Basic(name)},
		{
			ResourceName:            r.Address,
			ImportState:             true,
			ImportStateVerify:       true,
			ImportStateVerifyIgnore: r.ImportIgnores,
		},
	})
}

// removal drops the optional attributes and requires them to actually clear.
func (r Resource) removal(t *testing.T) {
	if r.Minimal == nil {
		t.Skip("no Minimal configuration: resource has no clearable optional attributes")
	}
	name := RandName()
	r.run(t, []resource.TestStep{
		{Config: r.Basic(name), ConfigPlanChecks: settles()},
		{
			Config:            r.Minimal(name),
			ConfigStateChecks: r.AfterMinimal,
			ConfigPlanChecks:  settles(),
		},
	})
}

// drift changes the object out of band and requires the next plan to notice.
//
// The assertion is ExpectResourceAction(Update) rather than a non-empty plan: if
// Read failed to detect the change, the plan would be empty and this fails with
// a message that says so.
func (r Resource) drift(t *testing.T) {
	if r.Drift == nil {
		t.Skip("no Drift function supplied")
	}
	name := RandName()
	var id string

	r.run(t, []resource.TestStep{
		{
			Config: r.Basic(name),
			Check:  captureID(r.Address, &id),
		},
		{
			PreConfig: func() {
				if id == "" {
					t.Fatal("drift: no id captured from the previous step")
				}
				if err := r.Drift(context.Background(), APIClient(t), id); err != nil {
					t.Fatalf("drift: mutating %s (%s) out of band: %v", r.TypeName, id, err)
				}
			},
			Config:           r.Basic(name),
			ConfigPlanChecks: updatesInPlace(r.Address),
		},
	})
}

func (r Resource) disappears(t *testing.T) {
	name := RandName()
	r.run(t, []resource.TestStep{
		{
			Config: r.Basic(name),
			Check:  r.deleteOutOfBand(t),
			// The object is gone by the time the plan runs, so Terraform
			// proposes recreating it.
			ExpectNonEmptyPlan: true,
		},
	})
}

// captureID records the resource id from state so a later step can reach the
// object directly. The id is not known when the steps are built.
func captureID(address string, into *string) resource.TestCheckFunc {
	return func(s *terraform.State) error {
		rs, ok := s.RootModule().Resources[address]
		if !ok {
			return fmt.Errorf("%s not found in state", address)
		}
		*into = rs.Primary.Attributes["id"]
		return nil
	}
}

func (r Resource) deleteOutOfBand(t *testing.T) resource.TestCheckFunc {
	return func(s *terraform.State) error {
		rs, ok := s.RootModule().Resources[r.Address]
		if !ok {
			return fmt.Errorf("%s not found in state", r.Address)
		}
		id := rs.Primary.Attributes["id"]
		if err := r.Delete(context.Background(), APIClient(t), id); err != nil {
			return fmt.Errorf("deleting %s (%s) out of band: %w", r.TypeName, id, err)
		}
		return nil
	}
}

// checkDestroy fails if any object of this type survived the test.
func (r Resource) checkDestroy(s *terraform.State) error {
	ctx := context.Background()
	var c *client.Client

	for _, rs := range s.RootModule().Resources {
		if rs.Type != r.TypeName {
			continue
		}
		if c == nil {
			built, err := apiClient(ctx)
			if err != nil {
				return fmt.Errorf("building API client for CheckDestroy: %w", err)
			}
			c = built
		}
		id := rs.Primary.Attributes["id"]
		err := r.Exists(ctx, c, id)
		if errors.Is(err, client.ErrNotFound) {
			continue
		}
		if err != nil {
			return fmt.Errorf("checking %s (%s) was destroyed: %w", r.TypeName, id, err)
		}
		return fmt.Errorf("%s (%s) still exists", r.TypeName, id)
	}
	return nil
}
