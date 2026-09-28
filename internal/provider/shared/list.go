// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package shared

import (
	"context"
	"encoding/json"
	"net/url"
	"strconv"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/core"
	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/provider/client"
)

// Base paths, one per policy family. A GET on these returns the whole ordered
// policy — rules and sections interleaved.
const (
	SecurityPath      = "/v1/policy/security"
	SignInPath        = "/v1/policy/sign-in"
	CustomizationPath = "/v1/policy/customization"
	AccessAndDataPath = "/v1/policy/access-and-data"
)

// Item is one entry of a policy listing.
//
// Two orderings come back and they are not the same. Position counts every entry
// including sections, so filtering down to rules leaves gaps in it.
// EvaluationOrder is set on rules only and stays contiguous, which is the one
// that describes the order rules are actually applied in.
type Item struct {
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

// Filters are the query parameters every policy family accepts. Families add
// their own on top — action for sign-in, control for security and
// customization — so each data source starts here and appends what its own
// schema carries.
//
// Filtering server-side rather than in HCL keeps a large policy cheap to query.
type Filters struct {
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

func (f Filters) Query() url.Values {
	q := url.Values{}
	if f.Name != "" {
		q.Set("name", f.Name)
	}
	for name, values := range map[string][]string{
		"id":          f.Ids,
		"mode":        f.Modes,
		"control":     f.Controls,
		"user":        f.Users,
		"userEmail":   f.UserEmails,
		"userGroup":   f.UserGroups,
		"deviceGroup": f.DeviceGroups,
	} {
		for _, v := range values {
			q.Add(name, v)
		}
	}
	setBool(q, "userExplicitOnly", f.UserExplicitOnly)
	setBool(q, "deviceGroupExplicitOnly", f.DeviceGroupExplicitOnly)
	setBool(q, "includeTotalCount", f.IncludeTotalCount)
	return q
}

func setBool(q url.Values, name string, v *bool) {
	if v != nil {
		q.Set(name, strconv.FormatBool(*v))
	}
}

// AddListParam appends a repeated query parameter from an optional list filter.
// A null or unknown list means the filter was not set and nothing is added.
func AddListParam(ctx context.Context, q url.Values, name string, list types.List, diags *diag.Diagnostics) {
	for _, v := range core.StringsFrom(ctx, list, diags) {
		q.Add(name, v)
	}
}

// ListClient reads one policy family's listing endpoint.
type ListClient struct {
	HTTP *client.Client
	Base string
}

type page struct {
	Data     []Item `json:"data"`
	PageInfo struct {
		HasNextPage bool   `json:"hasNextPage"`
		Cursor      string `json:"cursor"`
		TotalCount  *int64 `json:"totalCount"`
	} `json:"pageInfo"`
}

// Page is the pagination state after a listing.
type Page struct {
	HasNextPage bool
	Cursor      string
	// Total across every page. The API populates it on the first page only, so
	// ListRules keeps the first one it sees. Nil when the API omitted it.
	TotalCount *int64
}

// ListRules returns every rule in the policy, discarding the section entries.
//
// Paging is walked here rather than exposed: a data source returning only the
// first page would silently omit the rest, and HCL cannot ask for the next one.
func (c ListClient) ListRules(ctx context.Context, query url.Values) ([]Item, Page, error) {
	var (
		rules []Item
		p     Page
	)
	if query == nil {
		query = url.Values{}
	}
	query.Set("limit", "100")

	for {
		if p.Cursor != "" {
			query.Set("cursor", p.Cursor)
		}
		raw, err := c.HTTP.Do(ctx, "GET", c.Base+"?"+query.Encode(), nil)
		if err != nil {
			return nil, Page{}, err
		}
		var got page
		if err := json.Unmarshal(raw, &got); err != nil {
			return nil, Page{}, err
		}
		for _, item := range got.Data {
			if item.Type == "Rule" {
				rules = append(rules, item)
			}
		}

		total := p.TotalCount
		if total == nil {
			total = got.PageInfo.TotalCount
		}
		p = Page{HasNextPage: got.PageInfo.HasNextPage, Cursor: got.PageInfo.Cursor, TotalCount: total}
		if !p.HasNextPage || p.Cursor == "" {
			return rules, p, nil
		}
	}
}

// RowToState maps one listing entry onto the attributes shared by every plural
// rule data source. Families with extra columns add them to the returned map.
func RowToState(item Item, attrTypes map[string]attr.Type, diags *diag.Diagnostics) map[string]attr.Value {
	section := types.ObjectNull(core.NestedAttrs(attrTypes, "section"))
	if item.Section != nil {
		section = SectionToState(&SectionRef{Id: &item.Section.Id, Name: &item.Section.Name},
			core.NestedAttrs(attrTypes, "section"), diags)
	}

	return map[string]attr.Value{
		"id":          types.StringValue(item.Id),
		"name":        types.StringValue(item.Name),
		"mode":        core.StringOrNull(item.Mode),
		"description": core.StringOrNull(item.Description),
		"type_":       types.StringValue(item.Type),
		// Both orderings are exposed: position counts sections too and so has
		// gaps once the listing is filtered to rules, while evaluation_order is
		// the contiguous order rules are applied in.
		"position":         int64OrNull(item.Position),
		"evaluation_order": int64OrNull(item.EvaluationOrder),
		"section":          section,
	}
}

func int64OrNull(v *int64) types.Int64 {
	if v == nil {
		return types.Int64Null()
	}
	return types.Int64Value(*v)
}
