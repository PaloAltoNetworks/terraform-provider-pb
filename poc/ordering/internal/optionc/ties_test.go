// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package optionc

import (
	"path/filepath"
	"testing"

	"example.com/terraform-provider-orderpoc/internal/mockapi"
)

func TestTieRecord(t *testing.T) {
	c, err := mockapi.New(mockapi.Options{DataFile: filepath.Join(t.TempDir(), "d.json")})
	if err != nil {
		t.Fatal(err)
	}
	p := positionsFor(c)
	if _, tie := p.claim("web", "", 10, "rule:a", "a"); tie {
		t.Fatal("first claim is not a tie")
	}
	// Terraform plans a resource more than once in one process (refresh-only
	// and real plans, plan checks): the same item again is never a tie.
	if _, tie := p.claim("web", "", 10, "rule:a", "a"); tie {
		t.Error("re-planning the same item at the same position must not tie with itself")
	}
	if other, tie := p.claim("web", "", 10, "rule:b", "b"); !tie || other != "a" {
		t.Errorf("a second item at the same position must tie with the first, got %q %v", other, tie)
	}
	// Moving an item frees its old position for someone else: a swap.
	if _, tie := p.claim("web", "", 20, "rule:a", "a"); tie {
		t.Error("a moving to a free position")
	}
	if _, tie := p.claim("web", "", 10, "rule:b", "b"); tie {
		t.Error("b taking the position a just left must not tie")
	}
	// Containers and policies are separate scales.
	if _, tie := p.claim("web", "0SRX", 10, "rule:c", "c"); tie {
		t.Error("the same number in a section is not a tie with the top level")
	}
	if _, tie := p.claim("other", "", 10, "rule:d", "d"); tie {
		t.Error("the same number in another policy is not a tie")
	}
}
