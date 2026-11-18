// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package accessanddatarule

// TW-58085: temporary workaround for TW-57646, deleted with its call sites once GET omits unset lists.

// dropEmptySaasSpecificLists turns an empty applicationIds, urls or webClassifications into absent.
func (r *Response) dropEmptySaasSpecificLists() {
	if r.Applications == nil || r.Applications.Saas == nil || r.Applications.Saas.Specific == nil {
		return
	}
	specific := r.Applications.Saas.Specific
	if len(specific.ApplicationIds) == 0 {
		specific.ApplicationIds = nil
	}
	if len(specific.Urls) == 0 {
		specific.Urls = nil
	}
	if len(specific.WebClassifications) == 0 {
		specific.WebClassifications = nil
	}
}
