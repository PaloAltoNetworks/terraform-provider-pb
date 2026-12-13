// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package accessanddatarule

// TW-58085 / TW-60476: temporary workarounds deleted with call sites once GET omits unset lists.

func nilIfEmpty[T any](s []T) []T {
	if len(s) == 0 {
		return nil
	}
	return s
}

// dropEmptySaasSpecificLists turns an empty applicationIds, urls or webClassifications into absent.
func (r *Response) dropEmptySaasSpecificLists() {
	if r.Applications == nil || r.Applications.Saas == nil || r.Applications.Saas.Specific == nil {
		return
	}
	specific := r.Applications.Saas.Specific
	specific.ApplicationIds = nilIfEmpty(specific.ApplicationIds)
	specific.Urls = nilIfEmpty(specific.Urls)
	specific.WebClassifications = nilIfEmpty(specific.WebClassifications)
}

// dropEmptyTenantConditionLists turns empty lists under applications.tenantConditions into absent.
func (r *Response) dropEmptyTenantConditionLists() {
	if r.Applications == nil || r.Applications.TenantConditions == nil {
		return
	}
	tc := r.Applications.TenantConditions
	if tc.Google != nil {
		tc.Google.Domains = nilIfEmpty(tc.Google.Domains)
	}
	if tc.GoogleCloudConsole != nil {
		tc.GoogleCloudConsole.Domains = nilIfEmpty(tc.GoogleCloudConsole.Domains)
	}
	if tc.AWS != nil {
		tc.AWS.AccountIds = nilIfEmpty(tc.AWS.AccountIds)
		tc.AWS.Regions = nilIfEmpty(tc.AWS.Regions)
	}
	if tc.Microsoft365 != nil {
		tc.Microsoft365.Domains = nilIfEmpty(tc.Microsoft365.Domains)
		tc.Microsoft365.ResourceHosts = nilIfEmpty(tc.Microsoft365.ResourceHosts)
	}
	if tc.Slack != nil {
		tc.Slack.WorkspaceNames = nilIfEmpty(tc.Slack.WorkspaceNames)
	}
	if tc.Openai != nil {
		tc.Openai.AccountIds = nilIfEmpty(tc.Openai.AccountIds)
		tc.Openai.Domains = nilIfEmpty(tc.Openai.Domains)
		tc.Openai.PlanTypes = nilIfEmpty(tc.Openai.PlanTypes)
		tc.Openai.Structures = nilIfEmpty(tc.Openai.Structures)
	}
	if tc.Github != nil {
		tc.Github.AccountIds = nilIfEmpty(tc.Github.AccountIds)
	}
	if tc.Claudeai != nil {
		tc.Claudeai.AccountIds = nilIfEmpty(tc.Claudeai.AccountIds)
		tc.Claudeai.Domains = nilIfEmpty(tc.Claudeai.Domains)
	}
	for app, cond := range tc.Apps {
		cond.Domains = nilIfEmpty(cond.Domains)
		tc.Apps[app] = cond
	}
}
