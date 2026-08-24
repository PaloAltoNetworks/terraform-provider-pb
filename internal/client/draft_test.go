// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package client

import (
	"net/http"
	"testing"
)

func TestWithDraftVersion(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name   string
		method string
		path   string
		want   string
	}{
		// Versioned configuration: a read must see the draft, or the provider
		// cannot read back what it just wrote.
		{"rule read", http.MethodGet, "/v1/policy/security/rules/abc",
			"/v1/policy/security/rules/abc?configurationVersion=draft"},
		{"section read", http.MethodGet, "/v1/policy/access-and-data/sections/abc",
			"/v1/policy/access-and-data/sections/abc?configurationVersion=draft"},
		{"device group read", http.MethodGet, "/v1/device-groups/abc",
			"/v1/device-groups/abc?configurationVersion=draft"},
		{"user group read", http.MethodGet, "/v1/user-groups/abc",
			"/v1/user-groups/abc?configurationVersion=draft"},
		{"existing query string", http.MethodGet, "/v1/user-groups?limit=100",
			"/v1/user-groups?limit=100&configurationVersion=draft"},

		// Unversioned: these reject the parameter with a 400.
		{"users", http.MethodGet, "/v1/users?groupId=abc", "/v1/users?groupId=abc"},
		{"devices", http.MethodGet, "/v1/devices/abc", "/v1/devices/abc"},
		{"cloud storage", http.MethodGet, "/v1/integrations/cloud-storage/abc",
			"/v1/integrations/cloud-storage/abc"},
		{"pending changes", http.MethodGet, "/v1/configuration-management/draft/pending-changes",
			"/v1/configuration-management/draft/pending-changes"},

		// Writes target the draft implicitly; the parameter is read-side only.
		{"create", http.MethodPost, "/v1/policy/security/rules", "/v1/policy/security/rules"},
		{"update", http.MethodPut, "/v1/policy/security/rules/abc", "/v1/policy/security/rules/abc"},
		{"patch", http.MethodPatch, "/v1/policy/security/sections/abc", "/v1/policy/security/sections/abc"},
		{"delete", http.MethodDelete, "/v1/policy/security/rules/abc", "/v1/policy/security/rules/abc"},

		// An explicit caller choice wins.
		{"explicit version", http.MethodGet, "/v1/user-groups/abc?configurationVersion=active",
			"/v1/user-groups/abc?configurationVersion=active"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := withDraftVersion(tc.method, tc.path); got != tc.want {
				t.Errorf("withDraftVersion(%s, %q)\n got %q\nwant %q", tc.method, tc.path, got, tc.want)
			}
		})
	}
}
