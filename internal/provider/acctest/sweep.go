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

	"github.com/PaloAltoNetworks/terraform-provider-prisma-browser/internal/provider/client"
)

// Sweepers delete what a run that died between create and teardown left behind:
// the object is in the tenant but not in state, so CheckDestroy never sees it.
// Matching on the prefix is what stops a sweep touching anything else.
const NamePrefix = "tf-acc-test"

func SweepClient() (*client.Client, error) {
	for _, env := range []string{EnvClientID, EnvClientSecret, EnvTSGID} {
		if os.Getenv(env) == "" {
			return nil, fmt.Errorf("%s not set", env)
		}
	}
	return apiClient(context.Background())
}

// A policy listing interleaves rules and sections.
type policyItem struct {
	Id   string `json:"id"`
	Name string `json:"name"`
	Type string `json:"type"`
}

// Lists directly rather than via shared.ListRules, which discards sections. A
// failed delete is logged so one undeletable object does not strand the rest.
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
