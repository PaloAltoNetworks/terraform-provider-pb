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
// (KNOWN_ISSUES.md #1), and Terraform would otherwise create the rules at once.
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
  position {
    priority = 1
    type     = "Rule"
    id       = pb_sign_in_rule.a.id
  }

  position {
    priority = 2
    type     = "Rule"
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
  position {
    priority = 1
    type     = "Rule"
    id       = pb_sign_in_rule.b.id
  }

  position {
    priority = 2
    type     = "Rule"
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
  position {
    priority = 1
    type     = "Rule"
    id       = pb_sign_in_rule.a.id
  }

  position {
    priority = 2
    type     = "Rule"
    id       = pb_sign_in_rule.b.id
  }

`),
			},
			// Swap the managed pair. If the chain compacts them, the unmanaged
			// rule can no longer sit between them.
			{
				Config: configWithUnmanaged(a, b, `
  position {
    priority = 1
    type     = "Rule"
    id       = pb_sign_in_rule.b.id
  }

  position {
    priority = 2
    type     = "Rule"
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
  position {
    priority = 1
    type     = "Section"
    id       = pb_sign_in_section.sec.id
  }

  position {
    priority = 2
    type     = "Rule"
    id       = pb_sign_in_rule.a.id
  }

  position {
    priority = 3
    type     = "Rule"
    id       = pb_sign_in_rule.b.id
  }

`),
				Check: checkSections(t, map[string]bool{"a": false, "b": false}),
			},
			// a moves into the section.
			{
				Config: configWithSection(a, b, `
  position {
    priority = 1
    type     = "Section"
    id       = pb_sign_in_section.sec.id
  }

  position {
    priority = 2
    type     = "Rule"
    id       = pb_sign_in_rule.a.id
    section_id = pb_sign_in_section.sec.id
  }

  position {
    priority = 3
    type     = "Rule"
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
  position {
    priority = 1
    type     = "Section"
    id       = pb_sign_in_section.sec.id
  }

  position {
    priority = 2
    type     = "Rule"
    id       = pb_sign_in_rule.a.id
    section_id = pb_sign_in_section.sec.id
  }

  position {
    priority = 3
    type     = "Rule"
    id       = pb_sign_in_rule.b.id
    section_id = pb_sign_in_section.sec.id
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
  position {
    priority = 1
    type     = "Section"
    id       = pb_sign_in_section.sec.id
  }

  position {
    priority = 2
    type     = "Rule"
    id       = pb_sign_in_rule.a.id
  }

  position {
    priority = 3
    type     = "Rule"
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
  position {
    priority = 1
    type     = "Rule"
    id       = pb_sign_in_rule.a.id
  }

  position {
    priority = 2
    type     = "Rule"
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

					n, err := strconv.Atoi(st.Attributes["position.#"])
					if err != nil || n == 0 {
						return fmt.Errorf("imported no position blocks (%q)", st.Attributes["position.#"])
					}

					// Priorities ascend in steps, and the baseline rule — which
					// the API refuses to move — must not be among them.
					baseline, err := baselineID(t)
					if err != nil {
						return err
					}
					for i := 0; i < n; i++ {
						id := st.Attributes[fmt.Sprintf("position.%d.id", i)]
						if id == baseline {
							return fmt.Errorf("the baseline rule %s was imported; it cannot be moved", id)
						}
						want := strconv.Itoa((i + 1) * 10)
						if got := st.Attributes[fmt.Sprintf("position.%d.priority", i)]; got != want {
							return fmt.Errorf("position %d: priority %q, want %q", i, got, want)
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
  position {
    priority = 1
    type     = "Rule"
    id       = pb_sign_in_rule.a.id
  }

  position {
    priority = 2
    type     = "Rule"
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
  position {
    priority = 1
    type     = "Rule"
    id       = pb_sign_in_rule.b.id
  }

  position {
    priority = 2
    type     = "Rule"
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
// write two policy rules at once (KNOWN_ISSUES.md #1).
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

// regexpContains builds the ExpectError matcher, escaping the literal so an id
// is matched as text rather than as a pattern.
func regexpContains(literal string) *regexp.Regexp {
	return regexp.MustCompile(regexp.QuoteMeta(literal))
}
