// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package accessanddatarule

import (
	"encoding/json"
	"reflect"
	"testing"

	"github.com/PaloAltoNetworks/terraform-provider-prisma-browser/internal/provider/shared"
)

// Each case is a resolved-rule body captured from staging's dry run (see the plan's "Server gaps"),
// with what a GET of the same rule returns. One case per gap method.
func TestToGetShape(t *testing.T) {
	t.Parallel()

	falseValue := false
	unauthenticated := "unauthenticated"
	anyDimension := func() shared.ScopeAPI {
		return shared.ScopeAPI{
			DeviceGroups: shared.DeviceGroupsAPI{DeviceGroups: shared.EntityRefs{}, IsAny: true},
			Locations:    shared.LocationsAPI{Locations: shared.EntityRefs{}, IsAny: true},
			PrivateIps:   shared.PrivateIpsAPI{PrivateIps: shared.EntityRefs{}, IsAny: true},
			PublicIps:    shared.PublicIpsAPI{PublicIps: shared.EntityRefs{}, IsAny: true},
			Users:        shared.UsersAPI{Users: shared.EntityRefs{}, UserGroups: shared.EntityRefs{}, IsAny: true},
		}
	}

	tests := []struct {
		name     string
		resolved string
		check    func(t *testing.T, got Response)
	}{
		{
			name:     "Scope is echoed, not resolved: no scope becomes any in every dimension",
			resolved: `{"id":"<computed>"}`,
			check: func(t *testing.T, got Response) {
				if !reflect.DeepEqual(got.Scope, anyDimension()) {
					t.Errorf("scope = %+v, want every dimension any", got.Scope)
				}
			},
		},
		{
			name:     "Scope is echoed, not resolved: a sent dimension with members is not any",
			resolved: `{"scope":{"users":{"users":["0UR01"]}}}`,
			check: func(t *testing.T, got Response) {
				want := shared.UsersAPI{Users: shared.EntityRefs{"0UR01"}, UserGroups: shared.EntityRefs{}, IsAny: false}
				if !reflect.DeepEqual(got.Scope.Users, want) {
					t.Errorf("users = %+v, want %+v", got.Scope.Users, want)
				}
			},
		},
		{
			name:     "Applications are echoed, not resolved: omitted segments",
			resolved: `{"applications":{"saas":{"accessMode":"any"}}}`,
			check: func(t *testing.T, got Response) {
				apps := got.Applications
				if apps.Private.AccessMode != "none" || apps.NonWeb.AccessMode != "none" ||
					apps.LocalDesktop.AccessMode != "none" || apps.ApplicationGroups.AccessMode != "none" {
					t.Errorf("applications = %+v, want every omitted segment none", apps)
				}
			},
		},
		{
			name:     "TW-58085 SaaS specific lists: empty lists become absent",
			resolved: `{"applications":{"saas":{"accessMode":"specific","specific":{"applicationIds":[],"urls":[{"url":"*://example.com/*","strict_mode":true}],"webClassifications":[]}}}}`,
			check: func(t *testing.T, got Response) {
				specific := got.Applications.Saas.Specific
				if specific.ApplicationIds != nil || specific.WebClassifications != nil {
					t.Errorf("application ids = %#v, web classifications = %#v, want both absent", specific.ApplicationIds, specific.WebClassifications)
				}
				if !reflect.DeepEqual(specific.Urls, UrlPatterns{"*://example.com/*"}) {
					t.Errorf("urls = %v, want the configured pattern", specific.Urls)
				}
			},
		},
		{
			name:     "TW-60476 tenant condition lists: empty aws regions becomes absent",
			resolved: `{"applications":{"tenantConditions":{"aws":{"accountIds":["123456789012"],"regions":[]}}}}`,
			check: func(t *testing.T, got Response) {
				aws := got.Applications.TenantConditions.AWS
				if aws.Regions != nil {
					t.Errorf("aws.regions = %#v, want nil", aws.Regions)
				}
				if !reflect.DeepEqual(aws.AccountIds, []string{"123456789012"}) {
					t.Errorf("aws.accountIds = %#v, want the configured account ID", aws.AccountIds)
				}
			},
		},
		{
			name:     "Applications: allowManualConnection is echoed as sent, granting mode",
			resolved: `{"applications":{"nonWeb":{"accessMode":"anyAdminDefined"}}}`,
			check: func(t *testing.T, got Response) {
				if !reflect.DeepEqual(got.Applications.NonWeb.AllowManualConnection, &falseValue) {
					t.Errorf("allow manual connection = %v, want false", got.Applications.NonWeb.AllowManualConnection)
				}
			},
		},
		{
			name:     "Applications: allowManualConnection is echoed as sent, mode none",
			resolved: `{"applications":{"nonWeb":{"accessMode":"none","allowManualConnection":false}}}`,
			check: func(t *testing.T, got Response) {
				if got.Applications.NonWeb.AllowManualConnection != nil {
					t.Errorf("allow manual connection = %v, want absent as GET reports it", *got.Applications.NonWeb.AllowManualConnection)
				}
			},
		},
		{
			name:     "Pre-login access is not reduced",
			resolved: `{"authenticationState":"unauthenticated","access":{"action":"allow","mfaRequired":false,"customLabel":{"name":"x"}}}`,
			check: func(t *testing.T, got Response) {
				mfaRequired := false
				want := &Access{Action: "allow", MfaRequired: &mfaRequired}
				if !reflect.DeepEqual(got.Access, want) {
					t.Errorf("access = %+v, want the action and mfaRequired, which the decode restores on the GET too", got.Access)
				}
				if got.AuthenticationState == nil || *got.AuthenticationState != unauthenticated {
					t.Errorf("authentication state = %v, want unauthenticated", got.AuthenticationState)
				}
			},
		},
		{
			name:     "a standard rule's access is left alone",
			resolved: `{"access":{"action":"allow","mfaRequired":false}}`,
			check: func(t *testing.T, got Response) {
				want := &Access{Action: "allow", MfaRequired: &falseValue}
				if !reflect.DeepEqual(got.Access, want) {
					t.Errorf("access = %+v, want it unchanged", got.Access)
				}
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var got Response
			if err := json.Unmarshal([]byte(tt.resolved), &got); err != nil {
				t.Fatal(err)
			}
			got.toGetShape()
			tt.check(t, got)
		})
	}
}
