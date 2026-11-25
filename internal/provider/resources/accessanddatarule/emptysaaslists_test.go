// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package accessanddatarule

import (
	"reflect"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/core/testkit"
	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/provider/shared"
)

// TW-58085: tests of the temporary workaround for TW-57646, deleted with emptysaaslists.go.

func TestDropEmptySaasSpecificLists(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		in   SaasSpecificAPI
		want SaasSpecificAPI
	}{
		{
			name: "every empty list becomes absent",
			in:   SaasSpecificAPI{ApplicationIds: shared.EntityRefs{}, Urls: UrlPatterns{}, WebClassifications: []string{}},
			want: SaasSpecificAPI{},
		},
		{
			name: "lists with members are kept",
			in:   SaasSpecificAPI{ApplicationIds: shared.EntityRefs{"0AP01"}, Urls: UrlPatterns{"*://example.com/*"}, WebClassifications: []string{"news"}},
			want: SaasSpecificAPI{ApplicationIds: shared.EntityRefs{"0AP01"}, Urls: UrlPatterns{"*://example.com/*"}, WebClassifications: []string{"news"}},
		},
		{
			name: "only the empty list is dropped",
			in:   SaasSpecificAPI{ApplicationIds: shared.EntityRefs{}, Urls: UrlPatterns{"*://example.com/*"}, WebClassifications: []string{}},
			want: SaasSpecificAPI{Urls: UrlPatterns{"*://example.com/*"}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			specific := tt.in
			r := Response{Applications: &ApplicationsAPI{Saas: &SaasAPI{AccessMode: "specific", Specific: &specific}}}

			r.dropEmptySaasSpecificLists()

			if !reflect.DeepEqual(*r.Applications.Saas.Specific, tt.want) {
				t.Errorf("specific = %#v, want %#v", *r.Applications.Saas.Specific, tt.want)
			}
		})
	}
}

func TestDropEmptySaasSpecificListsToleratesMissingSections(t *testing.T) {
	t.Parallel()

	for name, r := range map[string]Response{
		"no applications": {},
		"no saas":         {Applications: &ApplicationsAPI{}},
		"no specific":     {Applications: &ApplicationsAPI{Saas: &SaasAPI{AccessMode: "any"}}},
	} {
		t.Run(name, func(t *testing.T) {
			r.dropEmptySaasSpecificLists()
		})
	}
}

// An import takes the read as it is, so an unset list the server returns as [] must be null in state,
// or the generated configuration would contain a list the schema rejects.
func TestReadStoresUnsetSaasListsAsNull(t *testing.T) {
	t.Parallel()

	urlsOnly := storedRule("")
	appsOnly := strings.Replace(urlsOnly,
		`"applicationIds":[],"urls":["*://example.com/*"]`,
		`"applicationIds":[{"id":"0AP01","name":"app"}],"urls":[]`, 1)
	if appsOnly == urlsOnly {
		t.Fatal("the fixture no longer has the lists this test rewrites")
	}

	tests := []struct {
		name     string
		stored   string
		wantNull []string
		wantSet  []string
	}{
		{"only urls set", urlsOnly, []string{"application_ids", "web_classifications"}, []string{"urls"}},
		{"only application ids set", appsOnly, []string{"urls", "web_classifications"}, []string{"application_ids"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			server := newFakeServer(t, nil, tt.stored)
			imported := planFor(t, minimalParts())
			imported.Id = types.StringValue("0RL01")

			got := refresh(t, server, imported)

			for _, attr := range tt.wantNull {
				if v := testkit.At(t, got, "applications", "saas", "specific", attr); !v.IsNull() {
					t.Errorf("%s = %v, want null", attr, v)
				}
			}
			for _, attr := range tt.wantSet {
				if v := testkit.At(t, got, "applications", "saas", "specific", attr); !v.IsKnown() || v.IsNull() {
					t.Errorf("%s = %v, want the stored members", attr, v)
				}
			}
		})
	}
}
