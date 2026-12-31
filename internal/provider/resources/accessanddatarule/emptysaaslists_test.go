// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package accessanddatarule

import (
	"reflect"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/PaloAltoNetworks/terraform-provider-prisma-browser/internal/core/testkit"
	"github.com/PaloAltoNetworks/terraform-provider-prisma-browser/internal/provider/shared"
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

func TestDropEmptyTenantConditionLists(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		in   TenantConditionsAPI
		want TenantConditionsAPI
	}{
		{
			name: "aws empty regions becomes nil while accountIds kept",
			in: TenantConditionsAPI{
				AWS: &AwsTenantConditionAPI{AccountIds: []string{"123456789012"}, Regions: []string{}},
			},
			want: TenantConditionsAPI{
				AWS: &AwsTenantConditionAPI{AccountIds: []string{"123456789012"}, Regions: nil},
			},
		},
		{
			name: "aws empty accountIds becomes nil while regions kept",
			in: TenantConditionsAPI{
				AWS: &AwsTenantConditionAPI{AccountIds: []string{}, Regions: []string{"us-east-1"}},
			},
			want: TenantConditionsAPI{
				AWS: &AwsTenantConditionAPI{AccountIds: nil, Regions: []string{"us-east-1"}},
			},
		},
		{
			name: "partial providers nil empty optional lists while empty providers are dropped",
			in: TenantConditionsAPI{
				Google:             &GoogleTenantConditionAPI{Domains: []string{}},
				GoogleCloudConsole: &GoogleCloudConsoleTenantConditionAPI{Domains: []string{}},
				AWS:                &AwsTenantConditionAPI{AccountIds: []string{}, Regions: []string{}},
				Microsoft365:       &Microsoft365TenantConditionAPI{Domains: []string{"contoso.com"}, ResourceHosts: []string{}},
				Slack:              &SlackTenantConditionAPI{WorkspaceNames: []string{}},
				Openai:             &OpenAITenantConditionAPI{AccountIds: []string{"org-1"}, Domains: []string{}, PlanTypes: []string{}, Structures: []string{}},
				Github:             &GitHubTenantConditionAPI{AccountIds: []string{}},
				Claudeai:           &ClaudeAITenantConditionAPI{AccountIds: []string{"org-2"}, Domains: []string{}},
				Apps:               map[string]AppTenantCondition{"zoom": {Domains: []string{}}, "panopto": {Domains: []string{"corp.example"}}},
			},
			want: TenantConditionsAPI{
				Microsoft365: &Microsoft365TenantConditionAPI{Domains: []string{"contoso.com"}, ResourceHosts: nil},
				Openai:       &OpenAITenantConditionAPI{AccountIds: []string{"org-1"}, Domains: nil, PlanTypes: nil, Structures: nil},
				Claudeai:     &ClaudeAITenantConditionAPI{AccountIds: []string{"org-2"}, Domains: nil},
				Apps:         map[string]AppTenantCondition{"panopto": {Domains: []string{"corp.example"}}},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			tc := tt.in
			r := Response{Applications: &ApplicationsAPI{TenantConditions: &tc}}

			r.dropEmptyTenantConditionLists()

			if !reflect.DeepEqual(*r.Applications.TenantConditions, tt.want) {
				t.Errorf("tenantConditions = %#v, want %#v", *r.Applications.TenantConditions, tt.want)
			}
		})
	}
}

func TestDropEmptyTenantConditionListsDropsAllEmptyTenantConditions(t *testing.T) {
	t.Parallel()

	r := Response{
		Applications: &ApplicationsAPI{
			TenantConditions: &TenantConditionsAPI{
				Google:             &GoogleTenantConditionAPI{Domains: []string{}},
				GoogleCloudConsole: &GoogleCloudConsoleTenantConditionAPI{Domains: []string{}},
				AWS:                &AwsTenantConditionAPI{AccountIds: []string{}, Regions: []string{}},
				Microsoft365:       &Microsoft365TenantConditionAPI{Domains: []string{}, ResourceHosts: []string{"host.contoso.com"}},
				Slack:              &SlackTenantConditionAPI{WorkspaceNames: []string{}},
				Openai:             &OpenAITenantConditionAPI{AccountIds: []string{}, Domains: []string{}, PlanTypes: []string{}, Structures: []string{}},
				Github:             &GitHubTenantConditionAPI{AccountIds: []string{}},
				Claudeai:           &ClaudeAITenantConditionAPI{AccountIds: []string{}, Domains: []string{}},
				Apps:               map[string]AppTenantCondition{"zoom": {Domains: []string{}}},
			},
		},
	}

	r.dropEmptyTenantConditionLists()

	if r.Applications.TenantConditions != nil {
		t.Errorf("tenantConditions = %#v, want nil", r.Applications.TenantConditions)
	}
}

func TestDropEmptyTenantConditionListsToleratesMissingSections(t *testing.T) {
	t.Parallel()

	for name, r := range map[string]Response{
		"no applications":      {},
		"no tenant conditions": {Applications: &ApplicationsAPI{}},
		"empty tenant struct":  {Applications: &ApplicationsAPI{TenantConditions: &TenantConditionsAPI{}}},
	} {
		t.Run(name, func(t *testing.T) {
			r.dropEmptyTenantConditionLists()
		})
	}
}

// TW-60476: a GET response with empty aws.regions must store regions as null in Terraform state.
func TestReadStoresEmptyAWSTenantConditionRegionsAsNull(t *testing.T) {
	t.Parallel()

	base := storedRule("")
	withAWS := strings.Replace(base,
		`"applicationGroups":{"accessMode":"none"}}`,
		`"applicationGroups":{"accessMode":"none"},"tenantConditions":{"aws":{"accountIds":["123456789012"],"regions":[]}}}`, 1)
	if withAWS == base {
		t.Fatal("the fixture no longer has the applicationGroups section this test rewrites")
	}

	server := newFakeServer(t, nil, withAWS)
	imported := planFor(t, minimalParts())
	imported.Id = types.StringValue("0RL01")

	got := refresh(t, server, imported)

	if v := testkit.At(t, got, "applications", "tenant_conditions", "aws", "regions"); !v.IsNull() {
		t.Errorf("aws.regions = %v, want null", v)
	}
	if v := testkit.At(t, got, "applications", "tenant_conditions", "aws", "account_ids"); !v.IsKnown() || v.IsNull() {
		t.Errorf("aws.account_ids = %v, want the stored account IDs", v)
	}
}
