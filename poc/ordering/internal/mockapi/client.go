// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package mockapi

import (
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strconv"
	"time"
)

type Options struct {
	// Path of the JSON file holding every policy. Lock files sit beside it.
	DataFile string
	// Optional JSON-lines file; one line per call.
	CallLog string
	// Simulated server time per write, held while the policy is locked. Makes
	// concurrent-write rejections observable, as they are on the real API.
	WriteDelay time.Duration
	// The real API rejects a write while another write to the same policy is
	// in progress. True lifts that, for runs that want to ignore it.
	AllowConcurrentWrites bool
	// Most rows ListPolicy returns per page, whatever limit the caller asks
	// for. 0 means no cap beyond the real API's. Tests set it low to force
	// paging.
	PageSizeCap int
}

type Client struct {
	opts Options
}

func New(opts Options) (*Client, error) {
	if opts.DataFile == "" {
		return nil, fmt.Errorf("%w: data file is required", ErrInvalid)
	}
	return &Client{opts: opts}, nil
}

type callRecord struct {
	Time   string `json:"time"`
	Op     string `json:"op"`
	Policy string `json:"policy"`
	OK     bool   `json:"ok"`
	Error  string `json:"error,omitempty"`
}

// Best effort: a logging failure must never fail the call it describes.
func (c *Client) record(op, policy string, err error) {
	if c.opts.CallLog == "" {
		return
	}
	rec := callRecord{Time: time.Now().UTC().Format(time.RFC3339Nano), Op: op, Policy: policy, OK: err == nil}
	if err != nil {
		rec.Error = err.Error()
	}
	line, mErr := json.Marshal(rec)
	if mErr != nil {
		return
	}
	f, oErr := os.OpenFile(c.opts.CallLog, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if oErr != nil {
		return
	}
	defer f.Close()
	_, _ = f.Write(append(line, '\n'))
}

// ListPolicies returns the names of every policy in the data file, sorted.
func (c *Client) ListPolicies() ([]string, error) {
	var names []string
	err := c.read(func(s *state) error {
		for n := range s.Policies {
			names = append(names, n)
		}
		return nil
	})
	sort.Strings(names)
	c.record("ListPolicies", "", err)
	return names, err
}

// Snapshot returns a copy of the stored items. It is NOT an API call: a
// provider must use ListPolicy and GetRule. Snapshot exists for tests and pocctl
// to inspect the mock's storage directly, and is not recorded in the call log. A
// policy nobody wrote to yet is empty, as a fresh tenant policy is.
func (c *Client) Snapshot(policy string) (Policy, error) {
	var out Policy
	err := c.read(func(s *state) error {
		out = clonePolicy(s.policy(policy))
		return nil
	})
	return out, err
}

// Page sizes of the real GetSecurityPolicy: limit defaults to 100 and may be
// at most 1000.
const (
	DefaultPageSize = 100
	MaxPageSize     = 1000
)

// ListPolicy is the real GetSecurityPolicy: the policy as flat rows in
// evaluation order, one page at a time. Each page is read separately, so a
// write between two pages shows up in the later one only, as it can on the
// real API. cursor "" starts from the beginning; limit 0 means the default.
func (c *Client) ListPolicy(policy, cursor string, limit int) (Page, error) {
	var out Page
	err := c.read(func(s *state) error {
		switch {
		case limit == 0:
			limit = DefaultPageSize
		case limit < 1 || limit > MaxPageSize:
			return fmt.Errorf("%w: limit must be between 1 and %d, got %d", ErrInvalid, MaxPageSize, limit)
		}
		if c.opts.PageSizeCap > 0 && limit > c.opts.PageSizeCap {
			limit = c.opts.PageSizeCap
		}
		offset := 0
		if cursor != "" {
			n, err := strconv.Atoi(cursor)
			if err != nil || n < 0 {
				return fmt.Errorf("%w: cursor %q", ErrInvalid, cursor)
			}
			offset = n
		}
		rows := rowsOf(s.policy(policy))
		if cursor == "" {
			total := len(rows)
			out.TotalCount = &total
		}
		end := min(offset+limit, len(rows))
		out.Items = []OrderEntry{}
		if offset < end {
			out.Items = rows[offset:end]
		}
		if end < len(rows) {
			out.HasNextPage = true
			out.Cursor = strconv.Itoa(end)
		}
		return nil
	})
	c.record("ListPolicy", policy, err)
	return out, err
}

// rowsOf is the listing of a policy: its items, without a rule's action.
func rowsOf(p *Policy) []OrderEntry {
	out := make([]OrderEntry, len(p.Items))
	for i, it := range p.Items {
		out[i] = OrderEntry{Type: it.Type, ID: it.ID, Description: it.Description, Position: it.Position,
			Enabled: it.Enabled, SectionID: it.SectionID}
	}
	return out
}

func clonePolicy(p *Policy) Policy {
	raw, err := json.Marshal(p)
	if err != nil {
		panic(err)
	}
	var out Policy
	if err := json.Unmarshal(raw, &out); err != nil {
		panic(err)
	}
	if out.Items == nil {
		out.Items = []Item{}
	}
	return out
}
