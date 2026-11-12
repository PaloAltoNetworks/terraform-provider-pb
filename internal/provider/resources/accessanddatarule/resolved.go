// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package accessanddatarule

// The resolved rule (the body a POST or PUT returns, dry run or not) has the request's shape. This
// file turns it into the GET shape, so a resolved rule and a read go through the same StateFromAPI.
//
// Permanent shape mapping, done at decode and kept after every server fix:
//   - references sent as ids and read back as {id,name}: shared.EntityRefs
//   - SaaS urls sent as {url,strict_mode} objects and read back as strings: UrlPatterns
//   - dlpProfileId sent, dlpProfile {id,name} read back: DataControls.UnmarshalJSON
//   - an empty description read as null: core.StringOrNull in state.go
//   - an absent authenticationState read as "authenticated": authenticateStateTerraformState in state.go
//   - the placeholder id of a dry-run create: client.DryRunSentinelID
//
// Every other method here covers one server gap, named in its comment after the gap's title in the
// plan's "Server gaps" section, and is deleted when that gap is fixed. None of them reaches inside a
// control except reducePreloginAccess, which replaces the whole access section.

// toGetShape applies the gap methods to a resolved rule. A GET body passes through unchanged.
func (r *Response) toGetShape() {
	r.Scope.ResolveEchoedScope()
	r.fillOmittedSegments()
	r.fillSaasSpecificLists()
	r.resolveAllowManualConnection()
	r.reducePreloginAccess()
}

// fillOmittedSegments covers "Applications are echoed, not resolved: omitted segments". GET returns
// all five segments, and a segment the request left out is stored as none.
func (r *Response) fillOmittedSegments() {
	if r.Applications == nil {
		r.Applications = &ApplicationsAPI{}
	}
	apps := r.Applications
	if apps.Saas == nil {
		apps.Saas = &SaasAPI{AccessMode: "none"}
	}
	if apps.Private == nil {
		apps.Private = &PrivateAPI{AccessMode: "none"}
	}
	if apps.NonWeb == nil {
		apps.NonWeb = &NonWebAPI{AccessMode: "none"}
	}
	if apps.LocalDesktop == nil {
		apps.LocalDesktop = &LocalDesktopAPI{AccessMode: "none"}
	}
	if apps.ApplicationGroups == nil {
		apps.ApplicationGroups = &ApplicationGroupsAPI{AccessMode: "none"}
	}
}

// fillSaasSpecificLists covers "Applications: SaaS specific lists are omitted". GET always returns
// the three lists of a specific SaaS segment, empty when nothing is in them.
func (r *Response) fillSaasSpecificLists() {
	if r.Applications == nil || r.Applications.Saas == nil || r.Applications.Saas.Specific == nil {
		return
	}
	specific := r.Applications.Saas.Specific
	if specific.ApplicationIds == nil {
		specific.ApplicationIds = []string{}
	}
	if specific.Urls == nil {
		specific.Urls = UrlPatterns{}
	}
	if specific.WebClassifications == nil {
		specific.WebClassifications = []string{}
	}
}

// resolveAllowManualConnection covers "Applications: allowManualConnection is echoed as sent". GET
// returns the stored value, false unless set, for a nonWeb segment that grants access, and nothing
// for one with access mode none.
func (r *Response) resolveAllowManualConnection() {
	if r.Applications == nil || r.Applications.NonWeb == nil {
		return
	}
	nonWeb := r.Applications.NonWeb
	if nonWeb.AccessMode == "none" {
		nonWeb.AllowManualConnection = nil
		return
	}
	if nonWeb.AllowManualConnection == nil {
		manualConnection := false
		nonWeb.AllowManualConnection = &manualConnection
	}
}

// reducePreloginAccess covers "Pre-login access is not reduced". GET reports only the action of a
// pre-login rule, while the response renders the full access section.
func (r *Response) reducePreloginAccess() {
	if r.Access == nil || r.AuthenticationState == nil || *r.AuthenticationState != "unauthenticated" {
		return
	}
	r.Access = &Access{Action: r.Access.Action}
}
