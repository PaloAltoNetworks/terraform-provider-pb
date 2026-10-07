// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package acctest

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/url"
	"os"
	"strings"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/provider/client"
)

// Sweepers delete what a failed acceptance test left behind. A run that errors
// between create and the framework's teardown leaves the object in the tenant
// and nothing in state, so CheckDestroy never sees it — the usual cause is an
// apply that failed its consistency check, or a run killed on timeout.
//
// Everything swept is matched on the RandName prefix, so a sweep can only
// remove objects the suite itself created.

// NamePrefix is what RandName puts in front of every generated name.
const NamePrefix = "tf-acc-test"

// SweepClient builds the API client outside a *testing.T, which a sweeper has
// no access to.
func SweepClient() (*client.Client, error) {
	for _, env := range []string{EnvClientID, EnvClientSecret, EnvTSGID} {
		if os.Getenv(env) == "" {
			return nil, fmt.Errorf("%s not set", env)
		}
	}
	return apiClient(context.Background())
}

// policyItem is one entry of a policy listing: rules and sections interleaved.
type policyItem struct {
	Id   string `json:"id"`
	Name string `json:"name"`
	Type string `json:"type"`
}

// SweepPolicy deletes every entry of kind ("Rule" or "Section") in the policy
// at base whose name carries the test prefix.
//
// It lists rather than reusing shared.ListRules because that one discards
// sections, and a section left behind is as much of a leak as a rule.
//
// A delete that fails is logged and the sweep continues: one undeletable
// object should not strand the rest.
func SweepPolicy(ctx context.Context, c *client.Client, base, kind string, remove func(string) error) error {
	items, err := listPolicy(ctx, c, base)
	if err != nil {
		return fmt.Errorf("listing %s: %w", base, err)
	}

	for _, item := range items {
		if item.Type != kind || !strings.HasPrefix(item.Name, NamePrefix) {
			continue
		}
		if err := remove(item.Id); err != nil {
			log.Printf("[WARN] sweep: deleting %s %s (%s): %s", kind, item.Name, item.Id, err)
			continue
		}
		log.Printf("[INFO] sweep: deleted %s %s (%s)", kind, item.Name, item.Id)
	}
	return nil
}

func listPolicy(ctx context.Context, c *client.Client, base string) ([]policyItem, error) {
	var (
		items  []policyItem
		cursor string
	)
	for {
		query := url.Values{"limit": {"100"}}
		if cursor != "" {
			query.Set("cursor", cursor)
		}

		raw, err := c.Do(ctx, "GET", base+"?"+query.Encode(), nil)
		if err != nil {
			return nil, err
		}

		var got struct {
			Data     []policyItem `json:"data"`
			PageInfo struct {
				HasNextPage bool   `json:"hasNextPage"`
				Cursor      string `json:"cursor"`
			} `json:"pageInfo"`
		}
		if err := json.Unmarshal(raw, &got); err != nil {
			return nil, err
		}
		items = append(items, got.Data...)

		if !got.PageInfo.HasNextPage || got.PageInfo.Cursor == "" {
			return items, nil
		}
		cursor = got.PageInfo.Cursor
	}
}
