// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package securityrule

import (
	"context"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"

	gen "github.com/PaloAltoNetworks/terraform-provider-prisma-browser/internal/generated/resource_security_rule"
	"github.com/PaloAltoNetworks/terraform-provider-prisma-browser/internal/provider/client"
)

// Bodies captured from staging on 2026-11-26, with metadata and priority removed (neither is modelled).
// For each rule the real write returned the GET body byte for byte, so only the dry run and the GET are kept.
var resolvedFixtures = []struct {
	name, dryRun, get string
}{
	{
		name:   "values the server fills in",
		dryRun: `{"controls":{"allowedPrinters":{"action":"allowSpecific","allowSaveAsPdf":true,"allowedPrinters":["p1"]},"authenticationFactor":{"method":"pinCode","pinCode":{"maxFailedAttempts":5,"minLength":6}},"browserLock":{"action":"enable","idleTimeoutMinutes":0},"cast":{"action":"block"},"concurrentNumberOfDevices":{"action":"limited","limitMode":"byDeviceType","maxDesktopDevices":2,"maxMobileDevices":null},"enhancedTrackingProtection":{"action":"enable","excludeDomains":[]},"legacyPasswordManager":{"action":"enable","mfaPromptFrequencyMinutes":5,"mfaRequired":true},"sessionRefresh":{"action":"enable","maxSessionDuration":"7days","onBrowserClosed":false},"trustedCertificateAuthorities":{"additionalCertificates":[],"mode":"deviceTrustStore"}},"description":"","id":"<computed>","mode":"disabled","name":"tf-acc-test-probe58784-defaults","scope":{"deviceGroups":{"deviceGroups":[],"isAny":true},"locations":{"isAny":true,"locations":[]},"privateIps":{"isAny":true,"privateIps":[]},"publicIps":{"isAny":true,"publicIps":[]},"users":{"excludedUserGroups":[],"excludedUsers":[],"isAny":true,"userGroups":[],"users":[]}}}`,
		get:    `{"controls":{"allowedPrinters":{"action":"allowSpecific","allowSaveAsPdf":true,"allowedPrinters":["p1"]},"authenticationFactor":{"method":"pinCode","pinCode":{"maxFailedAttempts":5,"minLength":6}},"browserLock":{"action":"enable","idleTimeoutMinutes":0},"cast":{"action":"block"},"concurrentNumberOfDevices":{"action":"limited","limitMode":"byDeviceType","maxDesktopDevices":2,"maxMobileDevices":null},"enhancedTrackingProtection":{"action":"enable","excludeDomains":[]},"legacyPasswordManager":{"action":"enable","mfaPromptFrequencyMinutes":5,"mfaRequired":true},"sessionRefresh":{"action":"enable","maxSessionDuration":"7days","onBrowserClosed":false},"trustedCertificateAuthorities":{"additionalCertificates":[],"mode":"deviceTrustStore"}},"description":"","id":"0RL01M8CRQ8F71G5FVBY9GWA1G5PN","mode":"disabled","name":"tf-acc-test-probe58784-defaults","scope":{"deviceGroups":{"deviceGroups":[],"isAny":true},"locations":{"isAny":true,"locations":[]},"privateIps":{"isAny":true,"privateIps":[]},"publicIps":{"isAny":true,"publicIps":[]},"users":{"excludedUserGroups":[],"excludedUsers":[],"isAny":true,"userGroups":[],"users":[]}}}`,
	},
	{
		name:   "values the server drops: allowSaveAsPdf under allowAny",
		dryRun: `{"controls":{"allowedPrinters":{"action":"allowAny"},"authenticationFactor":{"identityProvider":{"forceReauthentication":true,"incognito":false,"profileSource":"useConfiguredAuthProfile"},"method":"identityProvider"}},"description":"probe","id":"<computed>","mode":"active","name":"tf-acc-test-probe58784-dropped","scope":{"deviceGroups":{"deviceGroups":[],"isAny":true},"locations":{"isAny":true,"locations":[]},"privateIps":{"isAny":true,"privateIps":[]},"publicIps":{"isAny":true,"publicIps":[]},"users":{"excludedUserGroups":[],"excludedUsers":[],"isAny":true,"userGroups":[],"users":[]}}}`,
		get:    `{"controls":{"allowedPrinters":{"action":"allowAny"},"authenticationFactor":{"identityProvider":{"forceReauthentication":true,"incognito":false,"profileSource":"useConfiguredAuthProfile"},"method":"identityProvider"}},"description":"probe","id":"0RL01M8CRQBFWQS0X3NN19BPFJFE2","mode":"active","name":"tf-acc-test-probe58784-dropped","scope":{"deviceGroups":{"deviceGroups":[],"isAny":true},"locations":{"isAny":true,"locations":[]},"privateIps":{"isAny":true,"privateIps":[]},"publicIps":{"isAny":true,"publicIps":[]},"users":{"excludedUserGroups":[],"excludedUsers":[],"isAny":true,"userGroups":[],"users":[]}}}`,
	},
}

// The writer has no ToGetShape because staging's dry run already answers in the GET shape: this fails
// once a captured dry run converts to different state than its GET, which is when a gap method is needed.
func TestDryRunConvertsToTheSameStateAsTheGet(t *testing.T) {
	t.Parallel()

	for _, tc := range resolvedFixtures {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dryRun := stateFromBody(t, tc.dryRun)
			read := stateFromBody(t, tc.get)

			if dryRun.Id.ValueString() != "<computed>" {
				t.Errorf("dry-run id = %s, want the placeholder", dryRun.Id)
			}
			dryRun.Id = read.Id
			if !dryRun.Controls.Equal(read.Controls) {
				t.Errorf("controls differ:\ndry run %s\nget     %s", dryRun.Controls, read.Controls)
			}
			if !dryRun.Scope.Equal(read.Scope) {
				t.Errorf("scope differs:\ndry run %s\nget     %s", dryRun.Scope, read.Scope)
			}
			if !dryRun.Name.Equal(read.Name) || !dryRun.Mode.Equal(read.Mode) || !dryRun.Description.Equal(read.Description) {
				t.Errorf("dry run = %s %s %s, get = %s %s %s", dryRun.Name, dryRun.Mode, dryRun.Description, read.Name, read.Mode, read.Description)
			}
		})
	}
}

func stateFromBody(t *testing.T, body string) gen.SecurityRuleModel {
	t.Helper()
	var api Response
	if err := client.Decode([]byte(body), &api); err != nil {
		t.Fatal(err)
	}
	var diags diag.Diagnostics
	m := StateFromAPI(context.Background(), api, gen.SecurityRuleModel{Id: types.StringNull()}, &diags)
	fatalOn(t, diags)
	return m
}
