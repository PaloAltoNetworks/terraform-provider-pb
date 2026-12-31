// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

// Acceptance tests live in the external test package so they can use
// internal/provider/acctest, which imports the provider registry. Keeping them here
// rather than in package devicegroup is what avoids an import cycle.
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
package devicegroup_test

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/compare"
	acctestrand "github.com/hashicorp/terraform-plugin-testing/helper/acctest"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/knownvalue"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
	"github.com/hashicorp/terraform-plugin-testing/statecheck"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
	"github.com/hashicorp/terraform-plugin-testing/tfjsonpath"

	"github.com/PaloAltoNetworks/terraform-provider-prismabrowser/internal/provider/acctest"
	"github.com/PaloAltoNetworks/terraform-provider-prismabrowser/internal/provider/client"
	"github.com/PaloAltoNetworks/terraform-provider-prismabrowser/internal/provider/resources/devicegroup"
)

const (
	address  = "prismabrowser_device_group.test"
	typeName = "prismabrowser_device_group"

	desktop   = "Desktop Browser"
	mobile    = "Mobile Browser"
	extension = "Browser Extension"
)

// CRUD walks the full cycle: create, read, update, read, delete, read.
//
// Only create and update are steps in the ordinary sense. Each read is the
// refresh Terraform runs after an apply, asserted as an empty plan — a resource
// whose Optional+Computed attributes go unknown on every plan never converges
// (the plan settles only via the plan modifier). Delete and the read after it
// are the framework's teardown
// and checkDestroy, which asks the API directly whether the object survived.
func TestAccDeviceGroup_CRUD(t *testing.T) {
	name := acctest.RandName()

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheck(t) },
		ProtoV6ProviderFactories: acctest.ProviderFactories,
		CheckDestroy:             checkDestroy(t),
		Steps: []resource.TestStep{
			// create with only the required attributes, read.
			{
				Config: config(name, desktop, ""),
				ConfigStateChecks: []statecheck.StateCheck{
					check("id", knownvalue.NotNull()),
					check("name", knownvalue.StringExact(name)),
					check("platform", knownvalue.StringExact(desktop)),
					check("attributes", knownvalue.Null()),
				},
				// PostApplyPostRefresh, not PostApply: the refresh half is what
				// catches a Read reporting the server's value differently from
				// the way the plan expressed it.
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
			// add three checks, read. The negate nobody configured must plan as a known false, not "(known after apply)".
			{
				Config: config(name, desktop, `
    screen_lock = { enabled = true }
    firewall    = { enabled = true, specific_vendors = ["Agnitum Ltd."] }
    os_version = {
      enabled = true
      windows = { versions = [{ enabled = true, major = "11", min_build_number = "22631" }] }
    }`),
				ConfigStateChecks: []statecheck.StateCheck{
					stateAt(at("screen_lock", "enabled"), knownvalue.Bool(true)),
					stateAt(at("firewall", "specific_vendors"), knownvalue.ListExact([]knownvalue.Check{knownvalue.StringExact("Agnitum Ltd.")})),
					stateAt(at("firewall", "any_vendor"), knownvalue.Null()),
					stateAt(at("os_version", "windows").AtMapKey("versions").AtSliceIndex(0).AtMapKey("major"), knownvalue.StringExact("11")),
					stateAt(at("os_version", "windows", "any"), knownvalue.Bool(false)),
					stateAt(at("os_version", "mac_os"), knownvalue.Null()),
				},
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{
						plancheck.ExpectResourceAction(address, plancheck.ResourceActionUpdate),
						plancheck.ExpectKnownValue(address, at("screen_lock", "negate"), knownvalue.Bool(false)),
						plancheck.ExpectKnownValue(address, at("os_version", "windows", "any"), knownvalue.Bool(false)),
					},
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
			// remove one check, change another and add a third in the same update, read.
			{
				Config: config(name, desktop, `
    firewall      = { enabled = true, any_vendor = true }
    serial_number = { enabled = true, negate = true, serials = ["SN-ACC-B", "SN-ACC-A"] }
    os_version = {
      enabled = true
      windows = { versions = [{ enabled = true, major = "11", min_build_number = "22631" }] }
    }`),
				ConfigStateChecks: []statecheck.StateCheck{
					stateAt(at("screen_lock"), knownvalue.Null()),
					stateAt(at("firewall", "any_vendor"), knownvalue.Bool(true)),
					stateAt(at("firewall", "specific_vendors"), knownvalue.Null()),
					stateAt(at("serial_number", "negate"), knownvalue.Bool(true)),
					stateAt(at("serial_number", "serials"), knownvalue.ListExact([]knownvalue.Check{knownvalue.StringExact("SN-ACC-B"), knownvalue.StringExact("SN-ACC-A")})),
				},
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply:             []plancheck.PlanCheck{plancheck.ExpectResourceAction(address, plancheck.ResourceActionUpdate)},
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
			// remove the attributes block, which disables every check, read.
			{
				Config: config(name, desktop, ""),
				ConfigStateChecks: []statecheck.StateCheck{
					check("attributes", knownvalue.Null()),
				},
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply:             []plancheck.PlanCheck{plancheck.ExpectResourceAction(address, plancheck.ResourceActionUpdate)},
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
			// an empty attributes block reads back as {} rather than null, read.
			{
				Config: configAttributes(name, desktop, "attributes = {}"),
				ConfigStateChecks: []statecheck.StateCheck{
					check("attributes", knownvalue.NotNull()),
					stateAt(at("screen_lock"), knownvalue.Null()),
				},
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply:             []plancheck.PlanCheck{plancheck.ExpectResourceAction(address, plancheck.ResourceActionUpdate)},
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
		},
	})
}

// Every desktop check with the server-filled values omitted; an empty plan after refresh proves no plan modifier is needed, and import proves Read rebuilds it all.
func TestAccDeviceGroup_desktopAllChecks(t *testing.T) {
	name := acctest.RandName()

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheck(t) },
		ProtoV6ProviderFactories: acctest.ProviderFactories,
		CheckDestroy:             checkDestroy(t),
		Steps: []resource.TestStep{
			{
				Config: config(name, desktop, desktopChecks),
				ConfigStateChecks: []statecheck.StateCheck{
					stateAt(at("privileged_process", "negate"), knownvalue.Bool(true)),
					stateAt(at("system_integrity", "negate"), knownvalue.Bool(true)),
					stateAt(at("os_version", "windows", "any"), knownvalue.Bool(false)),
					stateAt(at("os_version", "mac_os", "any"), knownvalue.Bool(true)),
					stateAt(at("os_version", "windows").AtMapKey("versions").AtSliceIndex(0).AtMapKey("editions"), knownvalue.Null()),
					stateAt(at("registry").AtMapKey("reg_keys").AtSliceIndex(0).AtMapKey("values"), knownvalue.Null()),
					stateAt(at("registry").AtMapKey("reg_keys").AtSliceIndex(1).AtMapKey("values"), knownvalue.ListSizeExact(1)),
					stateAt(at("device_manufacturer").AtMapKey("selected_vendors").AtSliceIndex(0).AtMapKey("models"), knownvalue.Null()),
					stateAt(at("cs_zta_score", "overall_score", "max"), knownvalue.Int64Exact(90)),
					stateAt(at("os_password", "min_length"), knownvalue.Int64Exact(8)),
					stateAt(at("browser_brand").AtMapKey("brands").AtSliceIndex(1).AtMapKey("brand"), knownvalue.StringExact("Edge")),
					stateAt(at("running_processes").AtMapKey("mac_os").AtSliceIndex(0).AtMapKey("team_identifier"), knownvalue.StringExact("ABCDE12345")),
					stateAt(at("file_existence").AtMapKey("win").AtSliceIndex(0).AtMapKey("path"), knownvalue.StringExact(`C:\acc.txt`)),
					stateAt(at("client_certificate").AtMapKey("issuer_certificates").AtSliceIndex(0).AtMapKey("dn").AtMapKey("cn"), knownvalue.StringExact("Acc CA")),
				},
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
			{
				ResourceName:            address,
				ImportState:             true,
				ImportStateVerify:       true,
				ImportStateVerifyIgnore: devicegroup.ImportIgnores(),
			},
		},
	})
}

// The same for a mobile group: mobile checks have no negate, and device_manufacturer is shared with desktop.
func TestAccDeviceGroup_mobileAllChecks(t *testing.T) {
	name := acctest.RandName()

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheck(t) },
		ProtoV6ProviderFactories: acctest.ProviderFactories,
		CheckDestroy:             checkDestroy(t),
		Steps: []resource.TestStep{
			{
				Config: config(name, mobile, mobileChecks),
				ConfigStateChecks: []statecheck.StateCheck{
					stateAt(at("mobile_root_jail_break_status", "enabled"), knownvalue.Bool(true)),
					stateAt(at("mobile_device_manufacturers", "vendors"), knownvalue.ListExact([]knownvalue.Check{knownvalue.StringExact("Samsung"), knownvalue.StringExact("Google")})),
					stateAt(at("mobile_os_version", "android").AtMapKey("os").AtSliceIndex(0).AtMapKey("min_security_patch"), knownvalue.StringExact("2024-01-01")),
					stateAt(at("mobile_device_management").AtMapKey("systems").AtSliceIndex(0).AtMapKey("configuration_value"), knownvalue.StringExact("cfg")),
					stateAt(at("device_manufacturer").AtMapKey("selected_vendors").AtSliceIndex(0).AtMapKey("models"), knownvalue.Null()),
				},
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
			{
				ResourceName:            address,
				ImportState:             true,
				ImportStateVerify:       true,
				ImportStateVerifyIgnore: devicegroup.ImportIgnores(),
			},
		},
	})
}

// GET omits a check stored with enabled = false, so the configured block must survive in state, and toggling it must be an ordinary update.
func TestAccDeviceGroup_disabledCheck(t *testing.T) {
	name := acctest.RandName()
	disabled := `
    screen_lock = { enabled = true }
    firewall    = { enabled = false, any_vendor = true }
    registry    = { enabled = false }`

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheck(t) },
		ProtoV6ProviderFactories: acctest.ProviderFactories,
		CheckDestroy:             checkDestroy(t),
		Steps: []resource.TestStep{
			{
				Config: config(name, desktop, disabled),
				ConfigStateChecks: []statecheck.StateCheck{
					stateAt(at("firewall", "enabled"), knownvalue.Bool(false)),
					stateAt(at("firewall", "any_vendor"), knownvalue.Bool(true)),
					stateAt(at("registry", "enabled"), knownvalue.Bool(false)),
				},
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
			{
				Config: config(name, desktop, `
    screen_lock = { enabled = true }
    firewall    = { enabled = true, any_vendor = true }
    registry    = { enabled = false }`),
				ConfigStateChecks: []statecheck.StateCheck{
					stateAt(at("firewall", "enabled"), knownvalue.Bool(true)),
				},
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply:             []plancheck.PlanCheck{plancheck.ExpectResourceAction(address, plancheck.ResourceActionUpdate)},
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
			{
				Config: config(name, desktop, disabled),
				ConfigStateChecks: []statecheck.StateCheck{
					stateAt(at("firewall", "enabled"), knownvalue.Bool(false)),
				},
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply:             []plancheck.PlanCheck{plancheck.ExpectResourceAction(address, plancheck.ResourceActionUpdate)},
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
		},
	})
}

// Import cannot recover a disabled check, so the next plan adds it back; that update must apply and settle, which is why ImportIgnores does not list it.
func TestAccDeviceGroup_importDisabledCheck(t *testing.T) {
	name := acctest.RandName()
	checks := `
    screen_lock = { enabled = true }
    firewall    = { enabled = false }`
	var id string

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheck(t) },
		ProtoV6ProviderFactories: acctest.ProviderFactories,
		CheckDestroy:             checkDestroy(t),
		Steps: []resource.TestStep{
			{
				PreConfig: func() {
					c := acctest.APIClient(t)
					created, err := devicegroup.NewAPI(c).Create(context.Background(), devicegroup.Body{
						Name:     name,
						Platform: desktop,
						Attributes: &devicegroup.Attributes{
							ScreenLock: &devicegroup.Toggle{Enabled: true},
							Firewall:   &devicegroup.VendorCheck{Enabled: false},
						},
					})
					if err != nil {
						t.Fatalf("creating %s out of band: %v", typeName, err)
					}
					id = created
					t.Cleanup(func() { _ = deleteOne(context.Background(), c, created) })
				},
				Config:             config(name, desktop, checks),
				ResourceName:       address,
				ImportState:        true,
				ImportStateIdFunc:  func(*terraform.State) (string, error) { return id, nil },
				ImportStatePersist: true,
				ImportStateCheck:   importedWithout("attributes.firewall.enabled"),
			},
			{
				Config: config(name, desktop, checks),
				ConfigStateChecks: []statecheck.StateCheck{
					stateAt(at("firewall", "enabled"), knownvalue.Bool(false)),
				},
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply:             []plancheck.PlanCheck{plancheck.ExpectResourceAction(address, plancheck.ResourceActionUpdate)},
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
		},
	})
}

// A rename is an update in place, and the id survives it.
func TestAccDeviceGroup_rename(t *testing.T) {
	name := acctest.RandName()
	sameID := statecheck.CompareValue(compare.ValuesSame())

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheck(t) },
		ProtoV6ProviderFactories: acctest.ProviderFactories,
		CheckDestroy:             checkDestroy(t),
		Steps: []resource.TestStep{
			{
				Config:            config(name, desktop, `screen_lock = { enabled = true }`),
				ConfigStateChecks: []statecheck.StateCheck{sameID.AddStateValue(address, tfjsonpath.New("id"))},
			},
			{
				Config: config(name+"-renamed", desktop, `screen_lock = { enabled = true }`),
				ConfigStateChecks: []statecheck.StateCheck{
					sameID.AddStateValue(address, tfjsonpath.New("id")),
					check("name", knownvalue.StringExact(name+"-renamed")),
				},
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply:             []plancheck.PlanCheck{plancheck.ExpectResourceAction(address, plancheck.ResourceActionUpdate)},
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
		},
	})
}

// platform changes in place: shared checks carry over, and a check only the old platform allows leaves configuration in the same apply.
func TestAccDeviceGroup_platformChange(t *testing.T) {
	name := acctest.RandName()
	sameID := statecheck.CompareValue(compare.ValuesSame())
	shared := `
    os_version    = { enabled = true, mac_os = { any = true } }
    browser_brand = { enabled = true, brands = [{ brand = "Chrome", min_version = "120" }] }`

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheck(t) },
		ProtoV6ProviderFactories: acctest.ProviderFactories,
		CheckDestroy:             checkDestroy(t),
		Steps: []resource.TestStep{
			{
				Config:            config(name, desktop, shared+"\n    screen_lock = { enabled = true }"),
				ConfigStateChecks: []statecheck.StateCheck{sameID.AddStateValue(address, tfjsonpath.New("id"))},
			},
			{
				Config: config(name, extension, shared),
				ConfigStateChecks: []statecheck.StateCheck{
					sameID.AddStateValue(address, tfjsonpath.New("id")),
					check("platform", knownvalue.StringExact(extension)),
					stateAt(at("screen_lock"), knownvalue.Null()),
					stateAt(at("os_version", "mac_os", "any"), knownvalue.Bool(true)),
					stateAt(at("browser_brand").AtMapKey("brands").AtSliceIndex(0).AtMapKey("brand"), knownvalue.StringExact("Chrome")),
				},
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply:             []plancheck.PlanCheck{plancheck.ExpectResourceAction(address, plancheck.ResourceActionUpdate)},
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
		},
	})
}

// The API silently drops a check that does not apply to the platform, so the plan must stop it, disabled or not.
func TestAccDeviceGroup_wrongPlatformRejected(t *testing.T) {
	name := acctest.RandName()

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheck(t) },
		ProtoV6ProviderFactories: acctest.ProviderFactories,
		CheckDestroy:             checkDestroy(t),
		Steps: []resource.TestStep{
			{
				Config:      config(name, mobile, `screen_lock = { enabled = true }`),
				PlanOnly:    true,
				ExpectError: regexp.MustCompile(`attributes.screen_lock does not apply to Mobile Browser groups`),
			},
			{
				Config:      config(name, extension, `firewall = { enabled = false }`),
				PlanOnly:    true,
				ExpectError: regexp.MustCompile(`attributes.firewall does not apply to Browser Extension groups`),
			},
		},
	})
}

// Importing an id that does not exist must fail, not create an empty state.
func TestAccDeviceGroup_importNotFound(t *testing.T) {
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheck(t) },
		ProtoV6ProviderFactories: acctest.ProviderFactories,
		CheckDestroy:             checkDestroy(t),
		Steps: []resource.TestStep{
			{
				Config:        config(acctest.RandName(), desktop, ""),
				ResourceName:  address,
				ImportState:   true,
				ImportStateId: randomID(),
				ExpectError:   regexp.MustCompile(`non-existent remote object`),
			},
		},
	})
}

// Drift mutates the object out of band; the next plan must propose putting it
// back. A Read that folds the response into prior state too generously reports
// no drift at all (#4). The assertion is ExpectResourceAction(Update) rather
// than a non-empty plan: if Read missed the change the plan is empty, and this
// says so.
func TestAccDeviceGroup_drift(t *testing.T) {
	name := acctest.RandName()
	checks := `
    screen_lock = { enabled = true }
    firewall    = { enabled = true, any_vendor = true }`
	var id string

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheck(t) },
		ProtoV6ProviderFactories: acctest.ProviderFactories,
		CheckDestroy:             checkDestroy(t),
		Steps: []resource.TestStep{
			{
				Config: config(name, desktop, checks),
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
				Config: config(name, desktop, checks),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{
						plancheck.ExpectResourceAction(address, plancheck.ResourceActionUpdate),
						plancheck.ExpectKnownValue(address, at("screen_lock", "enabled"), knownvalue.Bool(true)),
					},
					PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()},
				},
			},
		},
	})
}

// Disappears deletes the object out of band; the next plan must propose
// recreating it rather than erroring.
func TestAccDeviceGroup_disappears(t *testing.T) {
	name := acctest.RandName()

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheck(t) },
		ProtoV6ProviderFactories: acctest.ProviderFactories,
		CheckDestroy:             checkDestroy(t),
		Steps: []resource.TestStep{
			{
				Config: config(name, desktop, `screen_lock = { enabled = true }`),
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

func stateAt(path tfjsonpath.Path, want knownvalue.Check) statecheck.StateCheck {
	return statecheck.ExpectKnownValue(address, path, want)
}

// at builds a path under attributes through nested objects; list elements need AtSliceIndex on the result.
func at(keys ...string) tfjsonpath.Path {
	p := tfjsonpath.New("attributes")
	for _, k := range keys {
		p = p.AtMapKey(k)
	}
	return p
}

// importedWithout fails if the imported state carries the flatmap key, which a value Read cannot recover must not.
func importedWithout(key string) resource.ImportStateCheckFunc {
	return func(states []*terraform.InstanceState) error {
		for _, s := range states {
			if v, ok := s.Attributes[key]; ok {
				return fmt.Errorf("imported state has %s = %q, want it absent", key, v)
			}
		}
		return nil
	}
}

// randomID has the shape of a device group id, which no group in the tenant will have.
func randomID() string {
	return "0DG" + acctestrand.RandStringFromCharSet(26, "0123456789ABCDEFGHJKMNPQRSTVWXYZ")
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
	_, err := devicegroup.NewAPI(c).Read(ctx, id)
	return err
}

func deleteOne(ctx context.Context, c *client.Client, id string) error {
	return devicegroup.NewAPI(c).Delete(ctx, id)
}

// drift disables screen_lock behind Terraform's back. PUT is a full replace, so the rest of the group is resent as read.
func drift(ctx context.Context, c *client.Client, id string) error {
	api := devicegroup.NewAPI(c)
	got, err := api.Read(ctx, id)
	if err != nil {
		return fmt.Errorf("reading before drift: %w", err)
	}
	if got.Attributes == nil || got.Attributes.ScreenLock == nil {
		return fmt.Errorf("screen_lock is not enabled on %s, so there is nothing to drift", id)
	}
	got.Attributes.ScreenLock = nil
	return api.Update(ctx, id, devicegroup.Body{Name: got.Name, Platform: got.Platform, Attributes: got.Attributes})
}

// config is a group with the given checks inside attributes, or no attributes block when checks is empty.
func config(name, platform, checks string) string {
	if checks == "" {
		return configAttributes(name, platform, "")
	}
	return configAttributes(name, platform, "attributes = {\n    "+checks+"\n  }")
}

func configAttributes(name, platform, attributes string) string {
	return fmt.Sprintf(`
resource "prismabrowser_device_group" "test" {
  name     = %[1]q
  platform = %[2]q
  %[3]s
}
`, name, platform, attributes)
}

// desktopChecks enables every desktop check with values staging accepted; the ones the server fills in are omitted.
const desktopChecks = `
    screen_lock = { enabled = true }
    endpoint_protection = {
      enabled                = true
      selected_vendors       = ["360.CN"]
      last_definition_update = { enabled = true, timeframe = "1 week" }
    }
    firewall        = { enabled = true, any_vendor = false, specific_vendors = ["Agnitum Ltd."] }
    disk_encryption = { enabled = true, any_vendor = true }
    os_version = {
      enabled = true
      windows = { versions = [{ enabled = true, major = "10", min_build_number = "19045" }] }
      mac_os  = { any = true, versions = [{ enabled = true, major = "14", min_minor_version = "2" }] }
      linux   = { versions = [{ enabled = true, distro = "Ubuntu", min_version = "22.04" }] }
    }
    serial_number = { enabled = true, serials = ["SN-ACC-B", "SN-ACC-A"] }
    client_certificate = {
      enabled             = true
      issuer_certificates = [{ dn = { cn = "Acc CA" }, serial_number = "01", raw = "acc" }]
    }
    device_type        = { enabled = true, types = ["laptop", "desktop"] }
    cs_zta_score       = { enabled = true, overall_score = { min = 10, max = 90 }, customer_ids = ["c1"] }
    os_password        = { enabled = true, complexity = { enabled = true }, max_age = 90, min_length = 8 }
    normal_osboot_mode = { enabled = true }
    privileged_process = { enabled = true, negate = true }
    device_manufacturer = {
      enabled          = true
      selected_vendors = [{ manufacturer = "Dell" }, { manufacturer = "Apple", models = ["MacBook Pro"] }]
    }
    device_management = {
      enabled = true
      systems = [{ name = "Jamf" }, { name = "Azure AD", domains = ["example.com"] }]
    }
    system_integrity  = { enabled = true, negate = true }
    browser_brand     = { enabled = true, brands = [{ brand = "Chrome", min_version = "120" }, { brand = "Edge" }] }
    remote_connection = { enabled = true }
    registry = {
      enabled = true
      reg_keys = [
        { path = "HKEY_CURRENT_USER\\Software\\Acc" },
        { path = "HKEY_LOCAL_MACHINE\\SOFTWARE\\Acc", values = [{ name = "v", data = "1", type = "DWORD" }] },
      ]
    }
    location_services = { enabled = true }
    running_processes = {
      enabled = true
      win     = [{ name = "acc.exe" }]
      mac_os  = [{ name = "acc", team_identifier = "ABCDE12345" }]
    }
    file_existence = {
      enabled = true
      win     = [{ path = "C:\\acc.txt", certificate_thumbprint = "aa" }]
      mac_os  = [{ path = "/tmp/acc" }]
    }
    browser_eol = { enabled = true }`

// mobileChecks enables every mobile check with values staging accepted.
const mobileChecks = `
    mobile_root_jail_break_status = { enabled = true }
    mobile_screen_lock            = { enabled = true }
    mobile_device_manufacturers   = { enabled = true, vendors = ["Samsung", "Google"] }
    mobile_os_version = {
      enabled = true
      ios     = { any = false, os = [{ enabled = true, version = "17", latest = true }] }
      android = { any = false, os = [{ enabled = true, version = "14", min_security_patch = "2024-01-01", latest = true }] }
    }
    mobile_device_type       = { enabled = true, types = ["tablet"] }
    mobile_device_management = { enabled = true, systems = [{ name = "Other", configuration_value = "cfg" }] }
    device_manufacturer = {
      enabled          = true
      selected_vendors = [{ manufacturer = "Dell" }, { manufacturer = "Apple", models = ["MacBook Pro"] }]
    }`
