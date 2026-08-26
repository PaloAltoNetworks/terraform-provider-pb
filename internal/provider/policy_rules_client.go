// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"encoding/json"
	"net/url"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/client"
)

// Policy paths, one per family. GET on these returns the whole ordered policy.
const (
	securityPolicyPath      = "/v1/policy/security"
	signInPolicyPath        = "/v1/policy/sign-in"
	customizationPolicyPath = "/v1/policy/customization"
	accessAndDataPolicyPath = "/v1/policy/access-and-data"
)

// policyItem is one entry of a policy listing. The endpoint returns rules and
// sections interleaved in evaluation order, told apart by Type.
//
// Two orderings come back and they are not the same. Position counts every entry
// including sections, so filtering to rules leaves gaps in it. EvaluationOrder is
// set on rules only and stays contiguous, which is the one that describes the
// order rules are actually applied in.
type policyItem struct {
	Id              string  `json:"id"`
	Name            string  `json:"name"`
	Type            string  `json:"type"`
	Mode            *string `json:"mode"`
	Description     *string `json:"description"`
	Position        *int64  `json:"position"`
	EvaluationOrder *int64  `json:"evaluationOrder"`
	Section         *struct {
		Id   string `json:"id"`
		Name string `json:"name"`
	} `json:"section"`
}

// policyRuleFilters are the filters every policy family accepts. Families add
// their own on top — control for security and customization, action for sign-in,
// and a longer list for access-and-data — so each data source starts here and
// appends what its own schema carries.
//
// Filtering server-side rather than in HCL keeps large policies cheap to query.
type policyRuleFilters struct {
	Name                    string
	Ids                     []string
	Modes                   []string
	Controls                []string
	Users                   []string
	UserEmails              []string
	UserGroups              []string
	DeviceGroups            []string
	UserExplicitOnly        *bool
	DeviceGroupExplicitOnly *bool
	IncludeTotalCount       *bool
}

func (f policyRuleFilters) query() url.Values {
	q := url.Values{}
	if f.Name != "" {
		q.Set("name", f.Name)
	}
	for _, v := range f.Ids {
		q.Add("id", v)
	}
	for _, v := range f.Modes {
		q.Add("mode", v)
	}
	for _, v := range f.Controls {
		q.Add("control", v)
	}
	for _, v := range f.Users {
		q.Add("user", v)
	}
	for _, v := range f.UserEmails {
		q.Add("userEmail", v)
	}
	for _, v := range f.UserGroups {
		q.Add("userGroup", v)
	}
	for _, v := range f.DeviceGroups {
		q.Add("deviceGroup", v)
	}
	if f.UserExplicitOnly != nil {
		q.Set("userExplicitOnly", boolParam(*f.UserExplicitOnly))
	}
	if f.DeviceGroupExplicitOnly != nil {
		q.Set("deviceGroupExplicitOnly", boolParam(*f.DeviceGroupExplicitOnly))
	}
	if f.IncludeTotalCount != nil {
		q.Set("includeTotalCount", boolParam(*f.IncludeTotalCount))
	}
	return q
}

func boolParam(b bool) string {
	if b {
		return "true"
	}
	return "false"
}

type policyRulesClient struct {
	http *client.Client
	base string
}

type policyPage struct {
	Data     []policyItem `json:"data"`
	PageInfo struct {
		HasNextPage bool   `json:"hasNextPage"`
		Cursor      string `json:"cursor"`
	} `json:"pageInfo"`
}

// ListRules returns every rule in the policy, discarding the section entries.
//
// Paging is walked here rather than exposed: a data source returning only the
// first page would silently omit the rest, and HCL cannot ask for the next one.
func (c policyRulesClient) ListRules(ctx context.Context, query url.Values) ([]policyItem, bool, string, error) {
	var (
		rules       []policyItem
		cursor      string
		hasNextPage bool
	)
	if query == nil {
		query = url.Values{}
	}
	query.Set("limit", "100")

	for {
		if cursor != "" {
			query.Set("cursor", cursor)
		}
		raw, err := c.http.Do(ctx, "GET", c.base+"?"+query.Encode(), nil)
		if err != nil {
			return nil, false, "", err
		}
		var page policyPage
		if err := json.Unmarshal(raw, &page); err != nil {
			return nil, false, "", err
		}
		for _, item := range page.Data {
			if item.Type == "Rule" {
				rules = append(rules, item)
			}
		}

		hasNextPage, cursor = page.PageInfo.HasNextPage, page.PageInfo.Cursor
		if !hasNextPage || cursor == "" {
			return rules, hasNextPage, cursor, nil
		}
	}
}

// addListParam appends a repeated query parameter from an optional list filter.
// A null or unknown list means the filter was not set and nothing is added.
func addListParam(ctx context.Context, q url.Values, name string, list types.List, diags *diag.Diagnostics) {
	if list.IsNull() || list.IsUnknown() {
		return
	}
	var values []string
	diags.Append(list.ElementsAs(ctx, &values, false)...)
	for _, v := range values {
		q.Add(name, v)
	}
}

// addBoolParam sets a boolean query parameter, distinguishing "not set" from
// "set to false".
func addBoolParam(q url.Values, name string, v types.Bool) {
	if v.IsNull() || v.IsUnknown() {
		return
	}
	q.Set(name, boolParam(v.ValueBool()))
}
