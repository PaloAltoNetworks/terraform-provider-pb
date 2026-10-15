// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

// Acceptance tests for pb_policy_positions.
//
// These cover what the unit tests in moves_test.go cannot: moves_test asserts
// the shape of the payload this package builds, and says nothing about whether
// the API accepts it or where the rules actually end up. Everything here is a
// question that can only be answered by a tenant.
//
// resource.Test rather than resource.ParallelTest, and every rule chained with
// depends_on: the API fails with INTERNAL_ERROR on concurrent policy writes
// the API fails some concurrent rule creates, and Terraform would otherwise
// create the rules at once.
package policypositions_test

import (
	"context"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
	"github.com/hashicorp/terraform-plugin-testing/terraform"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/provider/acctest"
	pp "github.com/PaloAltoNetworks/terraform-provider-pb/internal/provider/resources/policypositions"
)

const (
	address    = "pb_policy_positions.test"
	policyType = "sign-in"
)

// Reorder is the test the resource exists for: declare two managed rules in one
// order, then swap them, and confirm the live policy followed.
//
// The assertion is on relative order, never on absolute position. Other rules
// live in the same tenant policy, so a rule's index is not stable between runs;
// only "a comes before b" is.
func TestAccPolicyPositions_Reorder(t *testing.T) {
	a, b := acctest.RandName(), acctest.RandName()

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheck(t) },
		ProtoV6ProviderFactories: acctest.ProviderFactories,
		CheckDestroy:             checkRulesDestroyed(t),
		Steps: []resource.TestStep{
			{
				Config: configPositions(a, b, `
  rule {
    priority = 1
    id       = pb_sign_in_rule.a.id
  }

  rule {
    priority = 2
    id       = pb_sign_in_rule.b.id
  }

`),
				Check: checkLiveOrder(t, "a", "b"),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
			// Swapped. An update, not a replacement: replacing would tear the
			// managed set out of the policy and put it back somewhere else.
			{
				Config: configPositions(a, b, `
  rule {
    priority = 1
    id       = pb_sign_in_rule.b.id
  }

  rule {
    priority = 2
    id       = pb_sign_in_rule.a.id
  }

`),
				Check: checkLiveOrder(t, "b", "a"),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply:             []plancheck.PlanCheck{plancheck.ExpectResourceAction(address, plancheck.ResourceActionUpdate)},
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
		},
	})
}

// UnmanagedRuleDisplacement measures what happens to a rule the configuration
// does not mention when the managed rules around it are reordered.
//
// This is the open question from the design: the API's "after" places the
// subject *immediately* after its anchor, so pinning a and b together should
// compact them and push anything between them aside — even though the payload
// never names that rule. The README claims unmanaged rules are left alone, and
// this test is what decides whether that claim is true.
//
// It asserts the behaviour rather than asking for it, so a change in either
// direction shows up as a failure and someone has to decide which is correct.
func TestAccPolicyPositions_UnmanagedRuleDisplacement(t *testing.T) {
	a, b := acctest.RandName(), acctest.RandName()

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheck(t) },
		ProtoV6ProviderFactories: acctest.ProviderFactories,
		CheckDestroy:             checkRulesDestroyed(t),
		Steps: []resource.TestStep{
			// Three rules exist; only a and b are managed. middle is created
			// between them and is absent from positions.
			{
				Config: configWithUnmanaged(a, b, `
  rule {
    priority = 1
    id       = pb_sign_in_rule.a.id
  }

  rule {
    priority = 2
    id       = pb_sign_in_rule.b.id
  }

`),
			},
			// Swap the managed pair. If the chain compacts them, the unmanaged
			// rule can no longer sit between them.
			{
				Config: configWithUnmanaged(a, b, `
  rule {
    priority = 1
    id       = pb_sign_in_rule.b.id
  }

  rule {
    priority = 2
    id       = pb_sign_in_rule.a.id
  }

`),
				Check: func(s *terraform.State) error {
					order, err := liveOrder(t)
					if err != nil {
						return err
					}
					ids := ruleIDs(s)
					iB, iA := indexOf(order, ids["b"]), indexOf(order, ids["a"])
					iMid := indexOf(order, ids["middle"])
					if iB < 0 || iA < 0 || iMid < 0 {
						return fmt.Errorf("a rule is missing from the live policy: a=%d b=%d middle=%d", iA, iB, iMid)
					}
					if iB > iA {
						return fmt.Errorf("managed order not applied: b at %d should precede a at %d", iB, iA)
					}
					if iMid > iB && iMid < iA {
						return fmt.Errorf(
							"unmanaged rule stayed between the managed pair (b=%d middle=%d a=%d) — "+
								"the managed block was not compacted, so README's claim holds and "+
								"Compute does not need the minimal-edit change", iB, iMid, iA)
					}
					return nil
				},
			},
		},
	})
}

// SectionMembership is the round trip this resource exists to make possible:
// a rule at top level moves into a section, then back out, both through
// configuration alone. Until the move carried sectionId this was unreachable —
// the rule resource has no settable section, so there was no other path.
func TestAccPolicyPositions_SectionMembership(t *testing.T) {
	a, b := acctest.RandName(), acctest.RandName()

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheck(t) },
		ProtoV6ProviderFactories: acctest.ProviderFactories,
		CheckDestroy:             checkRulesDestroyed(t),
		Steps: []resource.TestStep{
			// Both rules at top level, alongside the section.
			{
				Config: configWithSection(a, b, `
  section {
    priority = 1
    id       = pb_sign_in_section.sec.id
  }

  rule {
    priority = 2
    id       = pb_sign_in_rule.a.id
  }

  rule {
    priority = 3
    id       = pb_sign_in_rule.b.id
  }

`),
				Check: checkSections(t, map[string]bool{"a": false, "b": false}),
			},
			// a moves into the section.
			{
				Config: configWithSection(a, b, `
  section {
    priority = 1
    id       = pb_sign_in_section.sec.id

    rule {
      priority = 2
      id       = pb_sign_in_rule.a.id
    }
  }

  rule {
    priority = 3
    id       = pb_sign_in_rule.b.id
  }

`),
				Check: checkSections(t, map[string]bool{"a": true, "b": false}),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
			// b joins it, anchored on a — the move that depends on the batch
			// applying in order.
			{
				Config: configWithSection(a, b, `
  section {
    priority = 1
    id       = pb_sign_in_section.sec.id

    rule {
      priority = 2
      id       = pb_sign_in_rule.a.id
    }

    rule {
      priority = 3
      id       = pb_sign_in_rule.b.id
    }
  }

`),
				Check: checkSections(t, map[string]bool{"a": true, "b": true}),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
			// And back out again.
			{
				Config: configWithSection(a, b, `
  section {
    priority = 1
    id       = pb_sign_in_section.sec.id
  }

  rule {
    priority = 2
    id       = pb_sign_in_rule.a.id
  }

  rule {
    priority = 3
    id       = pb_sign_in_rule.b.id
  }

`),
				Check: checkSections(t, map[string]bool{"a": false, "b": false}),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
		},
	})
}

// Import adopts the whole policy: the id is the policy type, and every item
// except the baseline rule comes back as a block. ImportStateVerify is not
// usable here — import deliberately brings in more than the configuration
// declares — so the shape is checked directly.
func TestAccPolicyPositions_Import(t *testing.T) {
	a, b := acctest.RandName(), acctest.RandName()

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheck(t) },
		ProtoV6ProviderFactories: acctest.ProviderFactories,
		CheckDestroy:             checkRulesDestroyed(t),
		Steps: []resource.TestStep{
			{
				Config: configPositions(a, b, `
  rule {
    priority = 1
    id       = pb_sign_in_rule.a.id
  }

  rule {
    priority = 2
    id       = pb_sign_in_rule.b.id
  }
`),
			},
			{
				ResourceName:  address,
				ImportState:   true,
				ImportStateId: policyType,
				ImportStateCheck: func(states []*terraform.InstanceState) error {
					if len(states) != 1 {
						return fmt.Errorf("expected 1 imported instance, got %d", len(states))
					}
					st := states[0]
					if st.Attributes["id"] != policyType || st.Attributes["policy_type"] != policyType {
						return fmt.Errorf("id and policy_type must both be %q, got %q and %q",
							policyType, st.Attributes["id"], st.Attributes["policy_type"])
					}

					// Every imported block, top level and nested, keyed by the
					// priority it came back with.
					seen := map[string]string{} // priority -> id
					collect := func(prefix string) error {
						n, _ := strconv.Atoi(st.Attributes[prefix+"#"])
						for i := 0; i < n; i++ {
							p := fmt.Sprintf("%s%d.", prefix, i)
							seen[st.Attributes[p+"priority"]] = st.Attributes[p+"id"]
							if prefix == "section." {
								if err := func() error {
									m, _ := strconv.Atoi(st.Attributes[p+"rule.#"])
									for j := 0; j < m; j++ {
										q := fmt.Sprintf("%srule.%d.", p, j)
										seen[st.Attributes[q+"priority"]] = st.Attributes[q+"id"]
									}
									return nil
								}(); err != nil {
									return err
								}
							}
						}
						return nil
					}
					if err := collect("rule."); err != nil {
						return err
					}
					if err := collect("section."); err != nil {
						return err
					}
					if len(seen) == 0 {
						return fmt.Errorf("imported no blocks at all")
					}

					// Priorities are the API's own 1..N with no gaps, and the
					// baseline rule — which it refuses to move — is excluded.
					baseline, err := baselineID(t)
					if err != nil {
						return err
					}
					for i := 1; i <= len(seen); i++ {
						id, ok := seen[strconv.Itoa(i)]
						if !ok {
							return fmt.Errorf("no block imported with priority %d; got %v", i, seen)
						}
						if id == baseline {
							return fmt.Errorf("the baseline rule %s was imported; it cannot be moved", id)
						}
					}
					return nil
				},
			},
		},
	})
}

// MissingID covers the pre-flight check. A move naming an id that is not in the
// policy fails the whole atomic batch with an opaque message, so the resource
// looks first and names the id itself.
func TestAccPolicyPositions_MissingID(t *testing.T) {
	a, b := acctest.RandName(), acctest.RandName()

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheck(t) },
		ProtoV6ProviderFactories: acctest.ProviderFactories,
		CheckDestroy:             checkRulesDestroyed(t),
		Steps: []resource.TestStep{
			{
				Config: configPositions(a, b, `
  rule {
    priority = 1
    id       = pb_sign_in_rule.a.id
  }

  rule {
    priority = 2
    id       = "0RU0000000000000000000000000"
  }

`),
				ExpectError: regexpContains("0RU0000000000000000000000000"),
			},
		},
	})
}

// DeleteKeepsRules: destroying the positions resource stops Terraform managing
// the order and must not touch the policy. The second step drops only the
// positions resource from the configuration, leaving the rules in place.
func TestAccPolicyPositions_DeleteKeepsRules(t *testing.T) {
	a, b := acctest.RandName(), acctest.RandName()

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheck(t) },
		ProtoV6ProviderFactories: acctest.ProviderFactories,
		CheckDestroy:             checkRulesDestroyed(t),
		Steps: []resource.TestStep{
			{
				Config: configPositions(a, b, `
  rule {
    priority = 1
    id       = pb_sign_in_rule.b.id
  }

  rule {
    priority = 2
    id       = pb_sign_in_rule.a.id
  }

`),
				Check: checkLiveOrder(t, "b", "a"),
			},
			{
				Config: configRulesOnly(a, b),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{plancheck.ExpectResourceAction(address, plancheck.ResourceActionDestroy)},
				},
				// The order the last apply produced must survive the destroy.
				Check: checkLiveOrder(t, "b", "a"),
			},
		},
	})
}

// --- helpers -------------------------------------------------------------

// baselineID is the rule the API pins at the bottom and refuses to move.
func baselineID(t *testing.T) (string, error) {
	items, err := pp.NewAPI(acctest.APIClient(t)).ListOrder(context.Background(), policyType)
	if err != nil {
		return "", err
	}
	return pp.TrailingBaselineID(items), nil
}

// liveOrder reads the policy through the resource's own client, so a broken
// client fails these tests rather than hiding behind a second implementation.
func liveOrder(t *testing.T) ([]string, error) {
	t.Helper()
	items, err := pp.NewAPI(acctest.APIClient(t)).ListOrder(context.Background(), policyType)
	if err != nil {
		return nil, fmt.Errorf("reading live policy order: %w", err)
	}
	ids := make([]string, 0, len(items))
	for _, it := range items {
		ids = append(ids, it.Id)
	}
	return ids, nil
}

func indexOf(order []string, id string) int {
	for i, v := range order {
		if v == id {
			return i
		}
	}
	return -1
}

// ruleIDs maps the Terraform resource name of each rule to its API id.
func ruleIDs(s *terraform.State) map[string]string {
	out := map[string]string{}
	for name, rs := range s.RootModule().Resources {
		if rs.Type == "pb_sign_in_rule" {
			out[strings.TrimPrefix(name, "pb_sign_in_rule.")] = rs.Primary.Attributes["id"]
		}
	}
	return out
}

// checkLiveOrder asserts the named rules appear in the live policy in the given
// relative order. Relative, because unrelated rules share the tenant policy and
// absolute positions are not reproducible.
func checkLiveOrder(t *testing.T, names ...string) resource.TestCheckFunc {
	return func(s *terraform.State) error {
		order, err := liveOrder(t)
		if err != nil {
			return err
		}
		ids := ruleIDs(s)

		prev := -1
		for _, n := range names {
			i := indexOf(order, ids[n])
			if i < 0 {
				return fmt.Errorf("rule %q (%s) is not in the live policy", n, ids[n])
			}
			if i < prev {
				return fmt.Errorf("live order is wrong: expected %v, %q came before the rule preceding it", names, n)
			}
			prev = i
		}
		return nil
	}
}

// checkRulesDestroyed asserts the rules are gone once the whole case tears down.
// The positions resource has nothing of its own to destroy — Delete is a no-op —
// so this only watches the rules it ordered.
func checkRulesDestroyed(t *testing.T) resource.TestCheckFunc {
	return func(s *terraform.State) error {
		order, err := liveOrder(t)
		if err != nil {
			return err
		}
		for name, rs := range s.RootModule().Resources {
			if rs.Type != "pb_sign_in_rule" {
				continue
			}
			if indexOf(order, rs.Primary.Attributes["id"]) >= 0 {
				return fmt.Errorf("rule %s (%s) still exists", name, rs.Primary.Attributes["id"])
			}
		}
		return nil
	}
}

// --- configs -------------------------------------------------------------

// ruleConfig renders one sign-in rule. dependsOn chains creation so Terraform does not
// write two policy rules at once: the API fails some concurrent creates.
func ruleConfig(label, name, dependsOn string) string {
	dep := ""
	if dependsOn != "" {
		dep = fmt.Sprintf("\n  depends_on = [pb_sign_in_rule.%s]", dependsOn)
	}
	return fmt.Sprintf(`
resource "pb_sign_in_rule" %[1]q {
  name   = %[2]q
  mode   = "active"
  action = "block"

  scope = {
    users = { is_any = true }
  }%[3]s
}
`, label, name, dep)
}

func configRulesOnly(a, b string) string {
	return ruleConfig("a", a, "") + ruleConfig("b", b, "a")
}

func configPositions(a, b, positions string) string {
	return configRulesOnly(a, b) + fmt.Sprintf(`
resource "pb_policy_positions" "test" {
  policy_type = %[1]q

  %[2]s
}
`, policyType, positions)
}

// checkSections asserts, per rule label, whether the live policy has it inside
// a section.
func checkSections(t *testing.T, want map[string]bool) resource.TestCheckFunc {
	return func(s *terraform.State) error {
		items, err := pp.NewAPI(acctest.APIClient(t)).ListOrder(context.Background(), policyType)
		if err != nil {
			return err
		}
		inSection := map[string]bool{}
		for _, it := range items {
			inSection[it.Id] = it.Section != nil
		}
		ids := ruleIDs(s)
		for label, wantIn := range want {
			id, ok := ids[label]
			if !ok {
				return fmt.Errorf("rule %q not found in state", label)
			}
			if inSection[id] != wantIn {
				return fmt.Errorf("rule %q: in a section = %v, want %v", label, inSection[id], wantIn)
			}
		}
		return nil
	}
}

func configWithSection(a, b, positions string) string {
	return ruleConfig("a", a, "") + ruleConfig("b", b, "a") + fmt.Sprintf(`
resource "pb_sign_in_section" "sec" {
  name       = "%[1]s-sec"
  depends_on = [pb_sign_in_rule.b]
}

resource "pb_policy_positions" "test" {
  policy_type = %[2]q

  %[3]s
}
`, a, policyType, positions)
}

// configWithUnmanaged adds a third rule, created between a and b and absent
// from positions.
func configWithUnmanaged(a, b, positions string) string {
	return ruleConfig("a", a, "") +
		ruleConfig("middle", a+"-middle", "a") +
		ruleConfig("b", b, "middle") +
		fmt.Sprintf(`
resource "pb_policy_positions" "test" {
  policy_type = %[1]q

  %[2]s
}
`, policyType, positions)
}

// checkDescription asserts the block holding the id of the given resource, at
// any depth, carries the wanted priority and description. An empty description
// means the attribute is absent from state, which is how a null reads. Looked up
// by id, not by index: rule is a set, so its elements have no stable position.
func checkDescription(res string, priority int, description string) resource.TestCheckFunc {
	return func(s *terraform.State) error {
		rs, ok := s.RootModule().Resources[res]
		if !ok {
			return fmt.Errorf("%s not in state", res)
		}
		id := rs.Primary.ID

		attrs := s.RootModule().Resources[address].Primary.Attributes
		for k, v := range attrs {
			if !strings.HasSuffix(k, ".id") || v != id || k == "id" {
				continue
			}
			block := strings.TrimSuffix(k, ".id")
			if got := attrs[block+".priority"]; got != strconv.Itoa(priority) {
				return fmt.Errorf("%s: priority = %q, want %d", res, got, priority)
			}
			if got := attrs[block+".description"]; got != description {
				return fmt.Errorf("%s: description = %q, want %q", res, got, description)
			}
			return nil
		}
		return fmt.Errorf("%s (%s) is in no block of %s", res, id, address)
	}
}

// Description is client-side only: nothing in the API can hand it back, so it
// survives a read only because the provider carries it from state by id. The
// swap is the case the attribute exists for. The label stays with the rule while
// the priority moves, and the plan after apply is empty, so the carried value
// matches the configuration.
func TestAccPolicyPositions_Description(t *testing.T) {
	a, b := acctest.RandName(), acctest.RandName()

	config := func(pa, pb int, da, db string) string {
		return configPositions(a, b, fmt.Sprintf(`
  rule {
    priority    = %[1]d
    id          = pb_sign_in_rule.a.id
    description = %[3]q
  }

  rule {
    priority    = %[2]d
    id          = pb_sign_in_rule.b.id
    description = %[4]q
  }

`, pa, pb, da, db))
	}
	noReplan := resource.ConfigPlanChecks{
		PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
	}

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheck(t) },
		ProtoV6ProviderFactories: acctest.ProviderFactories,
		CheckDestroy:             checkRulesDestroyed(t),
		Steps: []resource.TestStep{
			{
				Config: config(1, 2, "block file download", "allow internal tools"),
				Check: resource.ComposeAggregateTestCheckFunc(
					checkDescription("pb_sign_in_rule.a", 1, "block file download"),
					checkDescription("pb_sign_in_rule.b", 2, "allow internal tools"),
				),
				ConfigPlanChecks: noReplan,
			},
			// Swapped: the labels stay with their rules.
			{
				Config: config(2, 1, "block file download", "allow internal tools"),
				Check: resource.ComposeAggregateTestCheckFunc(
					checkLiveOrder(t, "b", "a"),
					checkDescription("pb_sign_in_rule.a", 2, "block file download"),
					checkDescription("pb_sign_in_rule.b", 1, "allow internal tools"),
				),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply:             []plancheck.PlanCheck{plancheck.ExpectResourceAction(address, plancheck.ResourceActionUpdate)},
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
			// Only the text changes: an in-place update, and the order stays put.
			{
				Config: config(2, 1, "block uploads", "allow internal tools"),
				Check: resource.ComposeAggregateTestCheckFunc(
					checkLiveOrder(t, "b", "a"),
					checkDescription("pb_sign_in_rule.a", 2, "block uploads"),
					checkDescription("pb_sign_in_rule.b", 1, "allow internal tools"),
				),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply:             []plancheck.PlanCheck{plancheck.ExpectResourceAction(address, plancheck.ResourceActionUpdate)},
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
			// Optional: removing it leaves null, not an empty string.
			{
				Config: configPositions(a, b, `
  rule {
    priority = 2
    id       = pb_sign_in_rule.a.id
  }

  rule {
    priority = 1
    id       = pb_sign_in_rule.b.id
  }

`),
				Check: resource.ComposeAggregateTestCheckFunc(
					checkDescription("pb_sign_in_rule.a", 2, ""),
					checkDescription("pb_sign_in_rule.b", 1, ""),
				),
				ConfigPlanChecks: noReplan,
			},
		},
	})
}

// The same carry-over inside a section, for the section's own label and for a
// rule that is nested in it. b then moves in, and its label has to follow it
// into the section, since nesting comes from the live policy and not from where
// the configuration put the rule before.
func TestAccPolicyPositions_DescriptionInSection(t *testing.T) {
	a, b := acctest.RandName(), acctest.RandName()
	noReplan := resource.ConfigPlanChecks{
		PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
	}

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheck(t) },
		ProtoV6ProviderFactories: acctest.ProviderFactories,
		CheckDestroy:             checkRulesDestroyed(t),
		Steps: []resource.TestStep{
			{
				Config: configWithSection(a, b, `
  section {
    priority    = 1
    id          = pb_sign_in_section.sec.id
    description = "uploads"

    rule {
      priority    = 2
      id          = pb_sign_in_rule.a.id
      description = "block file download"
    }
  }

  rule {
    priority    = 3
    id          = pb_sign_in_rule.b.id
    description = "allow internal tools"
  }

`),
				Check: resource.ComposeAggregateTestCheckFunc(
					checkSections(t, map[string]bool{"a": true, "b": false}),
					checkDescription("pb_sign_in_section.sec", 1, "uploads"),
					checkDescription("pb_sign_in_rule.a", 2, "block file download"),
					checkDescription("pb_sign_in_rule.b", 3, "allow internal tools"),
				),
				ConfigPlanChecks: noReplan,
			},
			// b joins the section.
			{
				Config: configWithSection(a, b, `
  section {
    priority    = 1
    id          = pb_sign_in_section.sec.id
    description = "uploads"

    rule {
      priority    = 2
      id          = pb_sign_in_rule.a.id
      description = "block file download"
    }

    rule {
      priority    = 3
      id          = pb_sign_in_rule.b.id
      description = "allow internal tools"
    }
  }

`),
				Check: resource.ComposeAggregateTestCheckFunc(
					checkSections(t, map[string]bool{"a": true, "b": true}),
					checkDescription("pb_sign_in_section.sec", 1, "uploads"),
					checkDescription("pb_sign_in_rule.a", 2, "block file download"),
					checkDescription("pb_sign_in_rule.b", 3, "allow internal tools"),
				),
				ConfigPlanChecks: noReplan,
			},
		},
	})
}

// regexpContains builds the ExpectError matcher, escaping the literal so an id
// is matched as text rather than as a pattern.
func regexpContains(literal string) *regexp.Regexp {
	return regexp.MustCompile(regexp.QuoteMeta(literal))
}
