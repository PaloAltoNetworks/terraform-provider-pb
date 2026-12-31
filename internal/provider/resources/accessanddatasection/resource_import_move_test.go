// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package accessanddatasection_test

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/terraform"

	"github.com/PaloAltoNetworks/terraform-provider-prismabrowser/internal/provider/acctest"
	"github.com/PaloAltoNetworks/terraform-provider-prismabrowser/internal/provider/resources/accessanddatarule"
	"github.com/PaloAltoNetworks/terraform-provider-prismabrowser/internal/provider/resources/accessanddatasection"
)

// A rule that moves between two imported sections must survive the move, because an import records no listed rules.
func TestAccAccessAndDataSection_moveRuleAfterImport(t *testing.T) {
	name := acctest.RandName()
	dir := t.TempDir()
	var ruleID string

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheck(t) },
		ProtoV6ProviderFactories: acctest.ProviderFactories,
		CheckDestroy:             checkDestroy(t),
		Steps: []resource.TestStep{
			{
				PreConfig: func() {
					ruleID = seedImportedSections(t, name, dir)
				},
				Config: configImports(dir) + configMoveRule(name) + fmt.Sprintf(configMoveBefore, name),
			},
			{
				Config: configMoveRule(name) + fmt.Sprintf(configMoveAfter, name),
				Check: func(*terraform.State) error {
					if err := ruleStillExists(t, ruleID); err != nil {
						return err
					}
					return ruleInSectionB(t, dir, ruleID)
				},
			},
		},
	})
}

// Seeding after an import must not stop the section from deleting a rule someone adds outside Terraform later.
func TestAccAccessAndDataSection_deletesRuleAddedAfterImport(t *testing.T) {
	name := acctest.RandName()
	dir := t.TempDir()
	var ruleID, strayID string

	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { acctest.PreCheck(t) },
		ProtoV6ProviderFactories: acctest.ProviderFactories,
		CheckDestroy:             checkDestroy(t),
		Steps: []resource.TestStep{
			{
				PreConfig: func() {
					ruleID = seedImportedSections(t, name, dir)
				},
				Config: configImports(dir) + configMoveRule(name) + fmt.Sprintf(configMoveBefore, name),
			},
			{
				PreConfig: func() {
					strayID = createRule(t, name+"-stray")
					secA, err := os.ReadFile(filepath.Join(dir, "sec_a"))
					if err != nil {
						t.Fatalf("reading section a id: %v", err)
					}
					positions := accessanddatasection.PositionsBody{Positions: []string{ruleID, strayID}}
					if err := accessanddatasection.NewAPI(acctest.APIClient(t)).PutPositions(context.Background(), string(secA), positions); err != nil {
						t.Fatalf("adding the stray rule to section a: %v", err)
					}
				},
				Config: configMoveRule(name) + fmt.Sprintf(configRename, name),
				Check: func(*terraform.State) error {
					if err := ruleStillExists(t, ruleID); err != nil {
						return err
					}
					if err := ruleStillExists(t, strayID); err == nil {
						return fmt.Errorf("rule %s added after the import was not deleted", strayID)
					}
					return nil
				},
			},
		},
	})
}

func seedImportedSections(t *testing.T, name, dir string) string {
	t.Helper()
	ctx := context.Background()
	c := acctest.APIClient(t)
	sections := accessanddatasection.NewAPI(c)

	secA, err := sections.Create(ctx, accessanddatasection.Body{Name: name + "-a"})
	if err != nil {
		t.Fatalf("creating section a: %v", err)
	}
	t.Cleanup(func() { _ = sections.Delete(ctx, secA) })
	secB, err := sections.Create(ctx, accessanddatasection.Body{Name: name + "-b"})
	if err != nil {
		t.Fatalf("creating section b: %v", err)
	}
	t.Cleanup(func() { _ = sections.Delete(ctx, secB) })

	ruleID := createRule(t, name+"-rule")
	if err := sections.PutPositions(ctx, secA, accessanddatasection.PositionsBody{Positions: []string{ruleID}}); err != nil {
		t.Fatalf("placing the rule in section a: %v", err)
	}

	for file, id := range map[string]string{"sec_a": secA, "sec_b": secB, "rule": ruleID} {
		if err := os.WriteFile(filepath.Join(dir, file), []byte(id), 0o600); err != nil {
			t.Fatalf("writing %s id: %v", file, err)
		}
	}
	return ruleID
}

func createRule(t *testing.T, name string) string {
	t.Helper()
	ctx := context.Background()
	rules := accessanddatarule.NewAPI(acctest.APIClient(t))
	rule, err := rules.Create(ctx, accessanddatarule.Body{
		Name: name,
		Mode: "active",
		Applications: accessanddatarule.ApplicationsBody{
			Saas:              &accessanddatarule.SaasBody{AccessMode: "any"},
			Private:           &accessanddatarule.PrivateBody{AccessMode: "none"},
			NonWeb:            &accessanddatarule.NonWebBody{AccessMode: "none"},
			LocalDesktop:      &accessanddatarule.LocalDesktopBody{AccessMode: "none"},
			ApplicationGroups: &accessanddatarule.ApplicationGroupsBody{AccessMode: "none"},
		},
		Access:   accessanddatarule.Access{Action: "allow"},
		Tracking: accessanddatarule.Tracking{LogLevel: "off"},
	})
	if err != nil {
		t.Fatalf("creating rule %s: %v", name, err)
	}
	t.Cleanup(func() { _ = rules.Delete(ctx, rule.Id) })
	return rule.Id
}

func ruleInSectionB(t *testing.T, dir, ruleID string) error {
	secB, err := os.ReadFile(filepath.Join(dir, "sec_b"))
	if err != nil {
		return fmt.Errorf("reading section b id: %w", err)
	}
	live, err := accessanddatasection.NewAPI(acctest.APIClient(t)).RulesInSection(context.Background(), string(secB))
	if err != nil {
		return fmt.Errorf("listing section b: %w", err)
	}
	for _, l := range live {
		if l.Id == ruleID {
			return nil
		}
	}
	return fmt.Errorf("rule %s is not in section b after the move", ruleID)
}

func ruleStillExists(t *testing.T, id string) error {
	_, err := accessanddatarule.NewAPI(acctest.APIClient(t)).Read(context.Background(), id)
	if err != nil {
		return fmt.Errorf("rule %s did not survive the move: %w", id, err)
	}
	return nil
}

const (
	configMoveBefore = `
resource "prismabrowser_access_and_data_section" "sec_a" {
  name  = "%[1]s-a"
  items = [{ id = prismabrowser_access_and_data_rule.r.id, name = prismabrowser_access_and_data_rule.r.name }]
}

resource "prismabrowser_access_and_data_section" "sec_b" {
  name  = "%[1]s-b"
  items = []
}
`
	configRename = `
resource "prismabrowser_access_and_data_section" "sec_a" {
  name  = "%[1]s-a-renamed"
  items = [{ id = prismabrowser_access_and_data_rule.r.id, name = prismabrowser_access_and_data_rule.r.name }]
}

resource "prismabrowser_access_and_data_section" "sec_b" {
  name  = "%[1]s-b"
  items = []
}
`
	configMoveAfter = `
resource "prismabrowser_access_and_data_section" "sec_a" {
  name  = "%[1]s-a"
  items = []
}

resource "prismabrowser_access_and_data_section" "sec_b" {
  name  = "%[1]s-b"
  items = [{ id = prismabrowser_access_and_data_rule.r.id, name = prismabrowser_access_and_data_rule.r.name }]
}
`
)

func configImports(dir string) string {
	return fmt.Sprintf(`
import {
  to = prismabrowser_access_and_data_section.sec_a
  id = file("%[1]s/sec_a")
}

import {
  to = prismabrowser_access_and_data_section.sec_b
  id = file("%[1]s/sec_b")
}

import {
  to = prismabrowser_access_and_data_rule.r
  id = file("%[1]s/rule")
}
`, dir)
}

func configMoveRule(name string) string {
	return fmt.Sprintf(`
resource "prismabrowser_access_and_data_rule" "r" {
  name = "%[1]s-rule"
  mode = "active"
  applications = {
    saas               = { access_mode = "any" }
    private            = { access_mode = "none" }
    non_web            = { access_mode = "none" }
    local_desktop      = { access_mode = "none" }
    application_groups = { access_mode = "none" }
  }
  access   = { action = "allow" }
  tracking = { log_level = "off" }
}
`, name)
}
