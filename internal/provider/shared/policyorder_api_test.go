// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package shared_test

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/provider/client"
	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/provider/shared"
)

type seen struct{ method, path, body string }

func recordingServer(t *testing.T, reply string) (*client.Client, *[]seen) {
	t.Helper()
	var got []seen
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		got = append(got, seen{r.Method, r.URL.Path, string(body)})
		_, _ = w.Write([]byte(reply))
	}))
	t.Cleanup(srv.Close)
	return client.New(srv.URL, "token"), &got
}

func TestPolicyAPIPutsTheOrderOfThePolicy(t *testing.T) {
	c, got := recordingServer(t, `{"message":"ok","itemsUpdated":2}`)
	api := shared.NewPolicyAPI(c, shared.AccessAndDataPath)

	err := api.PutPolicyOrder(t.Context(), []shared.OrderEntry{
		{Type: shared.OrderEntryRule, ID: "r1"},
		{Type: shared.OrderEntrySection, ID: "s1"},
		{Type: shared.OrderEntryRule, ID: "r2", SectionID: "s1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(*got) != 1 || (*got)[0].method != "PUT" || (*got)[0].path != "/v1/policy/access-and-data/positions" {
		t.Fatalf("got %+v", *got)
	}
	want := `{"positions":[{"type":"Rule","id":"r1"},{"type":"Section","id":"s1"},{"type":"Rule","id":"r2","sectionId":"s1"}]}`
	if (*got)[0].body != want {
		t.Errorf("a rule outside a section has no sectionId.\ngot  %s\nwant %s", (*got)[0].body, want)
	}
}

func TestPolicyAPIPutsTheOrderOfOneSection(t *testing.T) {
	c, got := recordingServer(t, `{"message":"ok","itemsUpdated":2}`)
	api := shared.NewPolicyAPI(c, shared.SecurityPath)

	if err := api.PutSectionOrder(t.Context(), "0SC01", []string{"r2", "r1"}); err != nil {
		t.Fatal(err)
	}
	if len(*got) != 1 || (*got)[0].method != "PUT" || (*got)[0].path != "/v1/policy/security/sections/0SC01/positions" {
		t.Fatalf("every policy family has the same endpoint shape: got %+v", *got)
	}
	var body map[string][]string
	if err := json.Unmarshal([]byte((*got)[0].body), &body); err != nil || len(body["positions"]) != 2 || body["positions"][0] != "r2" {
		t.Errorf("the body is the rule ids in order: %s", (*got)[0].body)
	}
}

func TestPolicyAPIListsEveryRow(t *testing.T) {
	c, got := recordingServer(t, `{"data":[{"id":"a","name":"A","type":"Rule","position":0},{"id":"s","name":"S","type":"Section","position":1}],"pageInfo":{"hasNextPage":false}}`)
	rows, err := shared.NewPolicyAPI(c, shared.AccessAndDataPath).ListRows(t.Context())
	if err != nil || len(rows) != 2 || rows[1].Type != "Section" {
		t.Fatalf("got %v %v", rows, err)
	}
	if len(*got) != 1 || (*got)[0].method != "GET" {
		t.Errorf("got %+v", *got)
	}
}
