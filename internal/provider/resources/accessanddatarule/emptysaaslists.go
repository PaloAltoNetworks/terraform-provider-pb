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

// dropEmptyTenantConditionLists turns empty lists under applications.tenantConditions into absent and drops providers left with no public fields.
func (r *Response) dropEmptyTenantConditionLists() {
	if r.Applications == nil || r.Applications.TenantConditions == nil {
		return
	}
	tc := r.Applications.TenantConditions
	if tc.Google != nil {
		tc.Google.Domains = nilIfEmpty(tc.Google.Domains)
		if len(tc.Google.Domains) == 0 {
			tc.Google = nil
		}
	}
	if tc.GoogleCloudConsole != nil {
		tc.GoogleCloudConsole.Domains = nilIfEmpty(tc.GoogleCloudConsole.Domains)
		if len(tc.GoogleCloudConsole.Domains) == 0 {
			tc.GoogleCloudConsole = nil
		}
	}
	if tc.AWS != nil {
		tc.AWS.AccountIds = nilIfEmpty(tc.AWS.AccountIds)
		tc.AWS.Regions = nilIfEmpty(tc.AWS.Regions)
		if len(tc.AWS.AccountIds) == 0 && len(tc.AWS.Regions) == 0 {
			tc.AWS = nil
		}
	}
	if tc.Microsoft365 != nil {
		tc.Microsoft365.Domains = nilIfEmpty(tc.Microsoft365.Domains)
		tc.Microsoft365.ResourceHosts = nilIfEmpty(tc.Microsoft365.ResourceHosts)
		if len(tc.Microsoft365.Domains) == 0 {
			tc.Microsoft365 = nil
		}
	}
	if tc.Slack != nil {
		tc.Slack.WorkspaceNames = nilIfEmpty(tc.Slack.WorkspaceNames)
		if len(tc.Slack.WorkspaceNames) == 0 {
			tc.Slack = nil
		}
	}
	if tc.Openai != nil {
		tc.Openai.AccountIds = nilIfEmpty(tc.Openai.AccountIds)
		tc.Openai.Domains = nilIfEmpty(tc.Openai.Domains)
		tc.Openai.PlanTypes = nilIfEmpty(tc.Openai.PlanTypes)
		tc.Openai.Structures = nilIfEmpty(tc.Openai.Structures)
		if len(tc.Openai.AccountIds) == 0 && len(tc.Openai.Domains) == 0 && len(tc.Openai.PlanTypes) == 0 && len(tc.Openai.Structures) == 0 {
			tc.Openai = nil
		}
	}
	if tc.Github != nil {
		tc.Github.AccountIds = nilIfEmpty(tc.Github.AccountIds)
		if len(tc.Github.AccountIds) == 0 {
			tc.Github = nil
		}
	}
	if tc.Claudeai != nil {
		tc.Claudeai.AccountIds = nilIfEmpty(tc.Claudeai.AccountIds)
		tc.Claudeai.Domains = nilIfEmpty(tc.Claudeai.Domains)
		if len(tc.Claudeai.AccountIds) == 0 && len(tc.Claudeai.Domains) == 0 {
			tc.Claudeai = nil
		}
	}
	for app, cond := range tc.Apps {
		cond.Domains = nilIfEmpty(cond.Domains)
		if len(cond.Domains) == 0 {
			delete(tc.Apps, app)
			continue
		}
		tc.Apps[app] = cond
	}
	if len(tc.Apps) == 0 {
		tc.Apps = nil
	}
	if tc.Google == nil && tc.GoogleCloudConsole == nil && tc.AWS == nil && tc.Microsoft365 == nil &&
		tc.Slack == nil && tc.Openai == nil && tc.Github == nil && tc.Claudeai == nil && len(tc.Apps) == 0 {
		r.Applications.TenantConditions = nil
	}
}
