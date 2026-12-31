// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package accessanddatarule_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/knownvalue"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
	"github.com/hashicorp/terraform-plugin-testing/statecheck"
	"github.com/hashicorp/terraform-plugin-testing/tfjsonpath"

	"github.com/PaloAltoNetworks/terraform-provider-prismabrowser/internal/provider/acctest"
)

// web_classifications is a set, so the order the server returns it in must not matter. These tests run
// the real provider through the Terraform CLI against a stateful fake of the access-and-data rules API
// whose server order differs from the configured order. It stores a rule's classifications in rank order, which
// is what a GET returns. A write response and a dry run return them in the order sent, unless sortWrites
// is set, in which case they are sorted into the same rank order.
type orderServer struct {
	*httptest.Server
	mu         sync.Mutex
	sortWrites bool
	// defaults, when set, is what the server fills in for a rule that sends no classifications.
	defaults []string
	rules    map[string]map[string]any
	next     int
}

var rank = map[string]int{"Military": 13, "WebHosting": 82, "AICodeAssistant": 91}

func rankSorted(in []any) []any {
	out := append([]any(nil), in...)
	sort.SliceStable(out, func(i, j int) bool {
		a, _ := out[i].(string)
		b, _ := out[j].(string)
		return rank[a] < rank[b]
	})
	return out
}

// specificOf returns the applications.saas.specific object of a rule, or nil when the rule has none.
func specificOf(rule map[string]any) map[string]any {
	apps, _ := rule["applications"].(map[string]any)
	saas, _ := apps["saas"].(map[string]any)
	specific, _ := saas["specific"].(map[string]any)
	return specific
}

func newOrderServer(t *testing.T) *orderServer {
	t.Helper()
	s := &orderServer{rules: map[string]map[string]any{}}
	s.Server = httptest.NewServer(http.HandlerFunc(s.handle))
	t.Cleanup(s.Close)

	t.Setenv("TF_ACC", "1")
	t.Setenv("PB_CLIENT_ID", "id")
	t.Setenv("PB_CLIENT_SECRET", "secret")
	t.Setenv("PB_TSG_ID", "tsg")
	t.Setenv("PB_ENDPOINT", s.URL)
	t.Setenv("PB_AUTH_URL", s.URL+"/token")
	return s
}

func (s *orderServer) setSortWrites(v bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sortWrites = v
}

func classifications(rule map[string]any) []any {
	list, _ := specificOf(rule)["webClassifications"].([]any)
	return list
}

func setClassifications(rule map[string]any, list []any) {
	specific := specificOf(rule)
	if specific == nil {
		return
	}
	if len(list) == 0 {
		delete(specific, "webClassifications")
		return
	}
	specific["webClassifications"] = list
}

// resolve builds the rule a write or dry run returns, in the GET shape.
func (s *orderServer) resolve(request map[string]any, id string) map[string]any {
	rule := map[string]any{}
	for k, v := range request {
		rule[k] = v
	}
	rule["id"] = id
	rule["priority"] = 1
	rule["description"] = ""
	rule["scope"] = map[string]any{
		"users":        map[string]any{"isAny": true, "users": []any{}, "userGroups": []any{}},
		"deviceGroups": map[string]any{"isAny": true, "deviceGroups": []any{}},
		"publicIps":    map[string]any{"isAny": true, "publicIps": []any{}},
		"privateIps":   map[string]any{"isAny": true, "privateIps": []any{}},
		"locations":    map[string]any{"isAny": true, "locations": []any{}},
	}
	access, _ := rule["access"].(map[string]any)
	if access != nil {
		if _, ok := access["mfaRequired"]; !ok {
			access["mfaRequired"] = false
		}
	}

	// A GET returns urls as plain strings; the request sends objects.
	if specific := specificOf(rule); specific != nil {
		if urls, ok := specific["urls"].([]any); ok {
			plain := make([]any, 0, len(urls))
			for _, u := range urls {
				entry, _ := u.(map[string]any)
				plain = append(plain, entry["url"])
			}
			specific["urls"] = plain
		}
	}
	if len(classifications(rule)) == 0 && len(s.defaults) > 0 {
		list := make([]any, 0, len(s.defaults))
		for _, d := range s.defaults {
			list = append(list, d)
		}
		setClassifications(rule, list)
	}
	return rule
}

func clone(rule map[string]any) map[string]any {
	raw, _ := json.Marshal(rule)
	out := map[string]any{}
	_ = json.Unmarshal(raw, &out)
	return out
}

func (s *orderServer) handle(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")

	if r.URL.Path == "/token" {
		_, _ = w.Write([]byte(`{"access_token":"t"}`))
		return
	}

	dryRun := r.URL.Query().Get("dryRun") == "true"
	id := ""
	if rest := strings.TrimPrefix(r.URL.Path, "/v1/policy/access-and-data/rules"); rest != "" {
		id = strings.TrimPrefix(rest, "/")
	}

	switch r.Method {
	case http.MethodGet:
		rule, ok := s.rules[id]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"message":"not found"}`))
			return
		}
		_ = json.NewEncoder(w).Encode(rule)
	case http.MethodDelete:
		delete(s.rules, id)
		w.WriteHeader(http.StatusNoContent)
	case http.MethodPost, http.MethodPut:
		var request map[string]any
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if r.Method == http.MethodPost {
			id = "sentinel"
			if !dryRun {
				s.next++
				id = fmt.Sprintf("rule-%d", s.next)
			}
		}
		response := s.resolve(request, id)
		if !dryRun {
			stored := clone(response)
			setClassifications(stored, rankSorted(classifications(stored)))
			s.rules[id] = stored
		}
		if s.sortWrites {
			setClassifications(response, rankSorted(classifications(response)))
		}
		_ = json.NewEncoder(w).Encode(response)
	}
}

func orderConfig(classifications string) string {
	extra := ""
	if classifications != "" {
		extra = "web_classifications = " + classifications
	}
	return fmt.Sprintf(`
resource "prismabrowser_access_and_data_rule" "test" {
  name = "order-test"
  mode = "active"
  applications = {
    saas = {
      access_mode = "specific"
      specific    = {
        urls = ["*://example.com/*"]
        %s
      }
    }
    private            = { access_mode = "none" }
    non_web            = { access_mode = "none" }
    local_desktop      = { access_mode = "none" }
    application_groups = { access_mode = "none" }
  }
  access   = { action = "allow" }
  tracking = { log_level = "off" }
}
`, extra)
}

const (
	sentOrder = `["WebHosting", "AICodeAssistant", "Military"]`
	getOrder  = `["Military", "WebHosting", "AICodeAssistant"]`
)

var classificationsPath = tfjsonpath.New("applications").AtMapKey("saas").AtMapKey("specific").AtMapKey("web_classifications")

func exactSet(values ...string) knownvalue.Check {
	checks := make([]knownvalue.Check, 0, len(values))
	for _, v := range values {
		checks = append(checks, knownvalue.StringExact(v))
	}
	return knownvalue.SetExact(checks)
}

func orderCase(t *testing.T, steps []resource.TestStep) {
	t.Helper()
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: acctest.ProviderFactories,
		Steps:                    steps,
	})
}

func emptyPlan() resource.ConfigPlanChecks {
	return resource.ConfigPlanChecks{PostApplyPostRefresh: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()}}
}

// Whatever order the server answers in, and whether or not it sorts the write response and the dry run,
// create and update succeed, the plan after apply is empty and an import matches the applied state.
func TestWebOrder_AnyServerOrder_AnyConfigOrder(t *testing.T) {
	for _, sorted := range []bool{false, true} {
		for _, order := range []string{sentOrder, getOrder} {
			t.Run(fmt.Sprintf("sortedWrites=%v/config=%s", sorted, order), func(t *testing.T) {
				s := newOrderServer(t)
				s.setSortWrites(sorted)
				other := sentOrder
				if order == sentOrder {
					other = getOrder
				}
				orderCase(t, []resource.TestStep{
					{
						Config: orderConfig(order),
						ConfigStateChecks: []statecheck.StateCheck{
							statecheck.ExpectKnownValue("prismabrowser_access_and_data_rule.test", classificationsPath, exactSet("Military", "WebHosting", "AICodeAssistant")),
						},
						ConfigPlanChecks: emptyPlan(),
					},
					{Config: orderConfig(other), ConfigPlanChecks: emptyPlan()},
					{ResourceName: "prismabrowser_access_and_data_rule.test", ImportState: true, ImportStateVerify: true},
				})
			})
		}
	}
}

// The server stops sorting between an apply and a later refresh: no diff appears.
func TestWebOrder_RefreshAfterServerStopsSorting_NoDiff(t *testing.T) {
	s := newOrderServer(t)
	s.setSortWrites(true)
	orderCase(t, []resource.TestStep{
		{Config: orderConfig(sentOrder)},
		{PreConfig: func() { s.setSortWrites(false) }, Config: orderConfig(sentOrder), PlanOnly: true},
	})
}

// Not configured, and a server that fills in default classifications in another order than it stores them.
func TestWebOrder_Unconfigured(t *testing.T) {
	for _, sorted := range []bool{false, true} {
		t.Run(fmt.Sprintf("sortedWrites=%v", sorted), func(t *testing.T) {
			s := newOrderServer(t)
			s.setSortWrites(sorted)
			s.defaults = []string{"WebHosting", "AICodeAssistant", "Military"}
			orderCase(t, []resource.TestStep{{Config: orderConfig(""), ConfigPlanChecks: emptyPlan()}})
		})
	}
}

// Not configured, and a server that returns no classifications: state is null.
func TestWebOrder_Unconfigured_NoServerDefault(t *testing.T) {
	newOrderServer(t)
	orderCase(t, []resource.TestStep{{
		Config:            orderConfig(""),
		ConfigStateChecks: []statecheck.StateCheck{statecheck.ExpectKnownValue("prismabrowser_access_and_data_rule.test", classificationsPath, knownvalue.Null())},
		ConfigPlanChecks:  emptyPlan(),
	}})
}
