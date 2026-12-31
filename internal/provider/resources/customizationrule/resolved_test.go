// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package customizationrule

import (
	"context"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"

	gen "github.com/PaloAltoNetworks/terraform-provider-prisma-browser/internal/generated/resource_customization_rule"
	"github.com/PaloAltoNetworks/terraform-provider-prisma-browser/internal/provider/client"
)

// Bodies captured from staging on 2026-11-27, with metadata and priority removed (neither is modelled).
// For each rule the real write returned the dry-run body, so only the dry run and the GET are kept.
// The bodies differ in one way only: a write echoes scope.locations in the order sent and GET sorts them, which a set ignores.
var resolvedFixtures = []struct {
	name, dryRun, get string
}{
	{
		name:   "values the server fills in",
		dryRun: `{"controls":{"backgroundImage":{"backgroundColor":"#102A43","invertLogoColor":false,"mode":"setFillColor","pageMode":"default"},"deploymentUpgrade":{"gracePeriodHours":4,"mode":"lts"},"managedShortcuts":{"mode":"setShortcuts","shortcuts":[{"name":"Intranet","pinned":false,"url":"https://intranet.example.com"}]},"onBrowserStartup":{"action":"openUrls","recommended":false,"urlsToOpen":["https://intranet.example.com"]},"sidebar":{"action":"enable"}},"description":"","id":"<computed>","mode":"disabled","name":"tf-acc-test-probe58785-sparse5","scope":{"deviceGroups":{"deviceGroups":[],"isAny":true},"locations":{"isAny":true,"locations":[]},"privateIps":{"isAny":true,"privateIps":[]},"publicIps":{"isAny":true,"publicIps":[]},"users":{"excludedUserGroups":[],"excludedUsers":[],"isAny":true,"userGroups":[],"users":[]}}}`,
		get:    `{"controls":{"backgroundImage":{"backgroundColor":"#102A43","invertLogoColor":false,"mode":"setFillColor","pageMode":"default"},"deploymentUpgrade":{"gracePeriodHours":4,"mode":"lts"},"managedShortcuts":{"mode":"setShortcuts","shortcuts":[{"name":"Intranet","pinned":false,"url":"https://intranet.example.com"}]},"onBrowserStartup":{"action":"openUrls","recommended":false,"urlsToOpen":["https://intranet.example.com"]},"sidebar":{"action":"enable"}},"description":"","id":"0RL01M8FE9ANGHB7MW70RCSEX9KMJ","mode":"disabled","name":"tf-acc-test-probe58785-sparse5","scope":{"deviceGroups":{"deviceGroups":[],"isAny":true},"locations":{"isAny":true,"locations":[]},"privateIps":{"isAny":true,"privateIps":[]},"publicIps":{"isAny":true,"publicIps":[]},"users":{"excludedUserGroups":[],"excludedUsers":[],"isAny":true,"userGroups":[],"users":[]}}}`,
	},
	{
		name:   "every control reachable without an uploaded asset",
		dryRun: `{"controls":{"adminMessages":{"messages":[{"description":"Read the policy","externalLink":"https://intranet.example.com/policy","externalLinkName":"Policy","pushMessage":false,"title":"Welcome"}],"mode":"enabled"},"autoLaunchExternalApplications":{"action":"bypassPrompt","rules":[{"allowedOrigins":["https://teams.example.com"],"protocol":"msteams"}]},"automaticClientCertificateSelection":{"action":"enable","rules":[{"filter":{"issuer":{"commonName":"Acme CA"}},"urlPatterns":["https://secure.example.com"]}]},"backgroundImage":{"invertLogoColor":false,"mode":"defaultBackground"},"brandColor":{"color":"#102A43","mode":"custom"},"browserIcon":{"mode":"usePrismaBrowserIcon"},"companyLogo":{"mode":"noCompanyLogo"},"companyName":{"mode":"setName","name":"Acme"},"customBrowserPreferences":{"mode":"enabled","preferences":"{\"a\":1}"},"customNotice":{"action":"showNotice","description":"Please read","frequency":"onlyOnce","title":"Notice"},"customProfilePreferences":{"mode":"enabled","preferences":"{\"b\":2}"},"defaultSearchProvider":{"action":"enable","recommended":false},"deploymentUpgrade":{"expediteCriticalSecurityUpdates":true,"gracePeriodHours":4,"majorReleaseDelayDays":7,"mode":"lts","patchDelayDays":3},"desktopSharing":{"action":"allow"},"homePage":{"customUrl":"https://intranet.example.com","mode":"customUrl","recommended":false,"showHomePageButton":false},"incognito":{"action":"block"},"managedShortcuts":{"mode":"setShortcuts","shortcuts":[{"name":"Intranet","pinned":true,"url":"https://intranet.example.com"}]},"microsoftAutoSso":{"action":"enable"},"newTabPage":{"customUrl":"https://intranet.example.com","pageType":"customUrl"},"onBrowserStartup":{"action":"openUrls","recommended":false,"urlsToOpen":["https://intranet.example.com"]},"onboardingWizard":{"enabled":true,"steps":{"customize":{"enabled":true},"extension":{"enabled":true},"import":{"enabled":false},"mobile":{"enabled":true},"passwordManager":{"enabled":true},"policy":{"enabled":true},"restriction":{"enabled":true},"welcome":{"enabled":true,"title":"Hello"}}},"pageTranslationGoogleTranslate":{"action":"alwaysOfferTranslation"},"profileSync":{"mode":"enabled","syncMode":"syncEverything"},"proxyAutoConfigurationPacFile":{"mode":"noPacFile"},"requestDesktopMobileSite":{"rules":[{"domain":"legacy.example.com","mode":"desktop"}]},"searchEngineContentFiltering":{"action":"enable","engines":[{"name":"Google"}]},"searchSuggestions":{"action":"enable"},"sidebar":{"action":"enable","shortcuts":[{"name":"Docs","openInSideview":true,"url":"https://docs.example.com"}]},"suggestDefaultBrowser":{"action":"suggest"},"themeColor":{"color":"#334E68","mode":"custom"},"trafficFlow":{"action":"allTraffic"}},"description":"every control we can reach without an uploaded asset","id":"<computed>","mode":"disabled","name":"tf-acc-test-probe58785-maximal","scope":{"deviceGroups":{"deviceGroups":[],"isAny":true},"locations":{"isAny":false,"locations":["US","DE","FR"]},"privateIps":{"isAny":false,"privateIps":["10.0.0.0/8"]},"publicIps":{"isAny":true,"publicIps":[]},"users":{"excludedUserGroups":[],"excludedUsers":[],"isAny":true,"userGroups":[],"users":[]}}}`,
		get:    `{"controls":{"adminMessages":{"messages":[{"description":"Read the policy","externalLink":"https://intranet.example.com/policy","externalLinkName":"Policy","pushMessage":false,"title":"Welcome"}],"mode":"enabled"},"autoLaunchExternalApplications":{"action":"bypassPrompt","rules":[{"allowedOrigins":["https://teams.example.com"],"protocol":"msteams"}]},"automaticClientCertificateSelection":{"action":"enable","rules":[{"filter":{"issuer":{"commonName":"Acme CA"}},"urlPatterns":["https://secure.example.com"]}]},"backgroundImage":{"invertLogoColor":false,"mode":"defaultBackground"},"brandColor":{"color":"#102A43","mode":"custom"},"browserIcon":{"mode":"usePrismaBrowserIcon"},"companyLogo":{"mode":"noCompanyLogo"},"companyName":{"mode":"setName","name":"Acme"},"customBrowserPreferences":{"mode":"enabled","preferences":"{\"a\":1}"},"customNotice":{"action":"showNotice","description":"Please read","frequency":"onlyOnce","title":"Notice"},"customProfilePreferences":{"mode":"enabled","preferences":"{\"b\":2}"},"defaultSearchProvider":{"action":"enable","recommended":false},"deploymentUpgrade":{"expediteCriticalSecurityUpdates":true,"gracePeriodHours":4,"majorReleaseDelayDays":7,"mode":"lts","patchDelayDays":3},"desktopSharing":{"action":"allow"},"homePage":{"customUrl":"https://intranet.example.com","mode":"customUrl","recommended":false,"showHomePageButton":false},"incognito":{"action":"block"},"managedShortcuts":{"mode":"setShortcuts","shortcuts":[{"name":"Intranet","pinned":true,"url":"https://intranet.example.com"}]},"microsoftAutoSso":{"action":"enable"},"newTabPage":{"customUrl":"https://intranet.example.com","pageType":"customUrl"},"onBrowserStartup":{"action":"openUrls","recommended":false,"urlsToOpen":["https://intranet.example.com"]},"onboardingWizard":{"enabled":true,"steps":{"customize":{"enabled":true},"extension":{"enabled":true},"import":{"enabled":false},"mobile":{"enabled":true},"passwordManager":{"enabled":true},"policy":{"enabled":true},"restriction":{"enabled":true},"welcome":{"enabled":true,"title":"Hello"}}},"pageTranslationGoogleTranslate":{"action":"alwaysOfferTranslation"},"profileSync":{"mode":"enabled","syncMode":"syncEverything"},"proxyAutoConfigurationPacFile":{"mode":"noPacFile"},"requestDesktopMobileSite":{"rules":[{"domain":"legacy.example.com","mode":"desktop"}]},"searchEngineContentFiltering":{"action":"enable","engines":[{"name":"Google"}]},"searchSuggestions":{"action":"enable"},"sidebar":{"action":"enable","shortcuts":[{"name":"Docs","openInSideview":true,"url":"https://docs.example.com"}]},"suggestDefaultBrowser":{"action":"suggest"},"themeColor":{"color":"#334E68","mode":"custom"},"trafficFlow":{"action":"allTraffic"}},"description":"every control we can reach without an uploaded asset","id":"0RL01M8FECGXQ7K4T1DWRQ6TZEZ10","mode":"disabled","name":"tf-acc-test-probe58785-maximal","scope":{"deviceGroups":{"deviceGroups":[],"isAny":true},"locations":{"isAny":false,"locations":["FR","DE","US"]},"privateIps":{"isAny":false,"privateIps":["10.0.0.0/8"]},"publicIps":{"isAny":true,"publicIps":[]},"users":{"excludedUserGroups":[],"excludedUsers":[],"isAny":true,"userGroups":[],"users":[]}}}`,
	},
	{
		name:   "a false agent_detection the server drops",
		dryRun: `{"controls":{"internalNetworkDetection":{"action":"enabled","hostDetection":{"expectedIpAddresses":["10.0.0.1"],"fqdn":"intranet.example.com"}}},"description":"","id":"<computed>","mode":"disabled","name":"tf-acc-test-probe58785-agentfalse","scope":{"deviceGroups":{"deviceGroups":[],"isAny":true},"locations":{"isAny":true,"locations":[]},"privateIps":{"isAny":true,"privateIps":[]},"publicIps":{"isAny":true,"publicIps":[]},"users":{"excludedUserGroups":[],"excludedUsers":[],"isAny":true,"userGroups":[],"users":[]}}}`,
		get:    `{"controls":{"internalNetworkDetection":{"action":"enabled","hostDetection":{"expectedIpAddresses":["10.0.0.1"],"fqdn":"intranet.example.com"}}},"description":"","id":"0RL01M8FECNJX2VHW0BZE6PS5H5CS","mode":"disabled","name":"tf-acc-test-probe58785-agentfalse","scope":{"deviceGroups":{"deviceGroups":[],"isAny":true},"locations":{"isAny":true,"locations":[]},"privateIps":{"isAny":true,"privateIps":[]},"publicIps":{"isAny":true,"publicIps":[]},"users":{"excludedUserGroups":[],"excludedUsers":[],"isAny":true,"userGroups":[],"users":[]}}}`,
	},
	{
		name:   "an update that removes description, scope and nested values",
		dryRun: `{"controls":{"deploymentUpgrade":{"gracePeriodHours":4,"mode":"lts"},"homePage":{"customUrl":"https://intranet.example.com","mode":"customUrl","recommended":false,"showHomePageButton":false},"incognito":{"action":"block"},"themeColor":{"color":"#102A43","mode":"custom"}},"description":"","id":"0RL01M8FECQYXR3A7TD1YMV7HKNQ1","mode":"disabled","name":"tf-acc-test-probe58785-reset","scope":{"deviceGroups":{"deviceGroups":[],"isAny":true},"locations":{"isAny":true,"locations":[]},"privateIps":{"isAny":true,"privateIps":[]},"publicIps":{"isAny":true,"publicIps":[]},"users":{"excludedUserGroups":[],"excludedUsers":[],"isAny":true,"userGroups":[],"users":[]}}}`,
		get:    `{"controls":{"deploymentUpgrade":{"gracePeriodHours":4,"mode":"lts"},"homePage":{"customUrl":"https://intranet.example.com","mode":"customUrl","recommended":false,"showHomePageButton":false},"incognito":{"action":"block"},"themeColor":{"color":"#102A43","mode":"custom"}},"description":"","id":"0RL01M8FECQYXR3A7TD1YMV7HKNQ1","mode":"disabled","name":"tf-acc-test-probe58785-reset","scope":{"deviceGroups":{"deviceGroups":[],"isAny":true},"locations":{"isAny":true,"locations":[]},"privateIps":{"isAny":true,"privateIps":[]},"publicIps":{"isAny":true,"publicIps":[]},"users":{"excludedUserGroups":[],"excludedUsers":[],"isAny":true,"userGroups":[],"users":[]}}}`,
	},
	{
		// Captured on 2026-12-02: the request sent no darkModeLogo and the server filled it in.
		name:   "a dark mode logo the server fills in",
		dryRun: `{"controls":{"companyLogo":{"companyLogoId":"6b072382-af85-4570-ae0c-5559dbe4879a.png","darkModeLogo":{"mode":"useDefaultLogo"},"mode":"setCompanyLogo"}},"description":"","id":"<computed>","mode":"active","name":"tf-probe-logo-plain","scope":{"deviceGroups":{"deviceGroups":[],"isAny":true},"locations":{"isAny":true,"locations":[]},"privateIps":{"isAny":true,"privateIps":[]},"publicIps":{"isAny":true,"publicIps":[]},"users":{"excludedUserGroups":[],"excludedUsers":[],"isAny":true,"userGroups":[],"users":[]}}}`,
		get:    `{"controls":{"companyLogo":{"companyLogoId":"6b072382-af85-4570-ae0c-5559dbe4879a.png","darkModeLogo":{"mode":"useDefaultLogo"},"mode":"setCompanyLogo"}},"description":"","id":"0RL01M8VK7DARKLOGO0000000001","mode":"active","name":"tf-probe-logo-plain","scope":{"deviceGroups":{"deviceGroups":[],"isAny":true},"locations":{"isAny":true,"locations":[]},"privateIps":{"isAny":true,"privateIps":[]},"publicIps":{"isAny":true,"publicIps":[]},"users":{"excludedUserGroups":[],"excludedUsers":[],"isAny":true,"userGroups":[],"users":[]}}}`,
	},
}

// The writer has no ToGetShape because staging's dry run already converts to the same state as its GET:
// this fails once a captured dry run converts to different state than its GET, which is when a gap method is needed.
func TestDryRunConvertsToTheSameStateAsTheGet(t *testing.T) {
	t.Parallel()

	for _, tc := range resolvedFixtures {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dryRun := stateFromBody(t, tc.dryRun)
			read := stateFromBody(t, tc.get)

			if dryRun.Id.ValueString() != client.DryRunSentinelID && !dryRun.Id.Equal(read.Id) {
				t.Errorf("dry-run id = %s, want the placeholder or the rule's id", dryRun.Id)
			}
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

func stateFromBody(t *testing.T, body string) gen.CustomizationRuleModel {
	t.Helper()
	var api Response
	if err := client.Decode([]byte(body), &api); err != nil {
		t.Fatal(err)
	}
	var diags diag.Diagnostics
	m := StateFromAPI(context.Background(), api, gen.CustomizationRuleModel{Id: types.StringNull()}, &diags)
	fatalOn(t, diags)
	return m
}
