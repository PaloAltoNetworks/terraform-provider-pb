// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package core

import (
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
)

func TestLint(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name   string
		schema schema.Schema
		want   string // substring of the expected problem, "" for a clean schema
	}{
		{
			name: "clean",
			schema: schema.Schema{Attributes: map[string]schema.Attribute{
				"name": schema.StringAttribute{Required: true},
				"id":   schema.StringAttribute{Computed: true},
				"opt": schema.SingleNestedAttribute{
					Optional: true,
					Attributes: map[string]schema.Attribute{
						"inner": schema.StringAttribute{Optional: true},
					},
				},
			}},
		},
		{
			// The case this lint exists for. The server fills the ancestor in,
			// and on the next plan objchange reads the non-Computed child in
			// prior state as an object the practitioner deleted.
			name: "required inside optional+computed object",
			schema: schema.Schema{Attributes: map[string]schema.Attribute{
				"opt": schema.SingleNestedAttribute{
					Optional: true,
					Computed: true,
					Attributes: map[string]schema.Attribute{
						"inner": schema.StringAttribute{Required: true},
					},
				},
			}},
			want: "opt.inner is Required inside an Optional+Computed ancestor",
		},
		{
			// Plain Optional is fine: left null it stays null, so there is no
			// server-written prior value for objchange to misread.
			name: "required inside plain optional object",
			schema: schema.Schema{Attributes: map[string]schema.Attribute{
				"opt": schema.SingleNestedAttribute{
					Optional: true,
					Attributes: map[string]schema.Attribute{
						"inner": schema.StringAttribute{Required: true},
					},
				},
			}},
		},
		{
			name: "required inside optional+computed list element",
			schema: schema.Schema{Attributes: map[string]schema.Attribute{
				"rows": schema.ListNestedAttribute{
					Optional: true,
					Computed: true,
					NestedObject: schema.NestedAttributeObject{
						Attributes: map[string]schema.Attribute{
							"mode": schema.StringAttribute{Required: true},
						},
					},
				},
			}},
			want: "rows.mode is Required inside an Optional+Computed ancestor",
		},
		{
			// Nested two deep: the flag has to survive the recursion.
			name: "required two levels under an optional+computed",
			schema: schema.Schema{Attributes: map[string]schema.Attribute{
				"a": schema.SingleNestedAttribute{
					Optional: true,
					Computed: true,
					Attributes: map[string]schema.Attribute{
						"b": schema.SingleNestedAttribute{
							Required: true,
							Attributes: map[string]schema.Attribute{
								"c": schema.StringAttribute{Required: true},
							},
						},
					},
				},
			}},
			want: "a.b.c is Required inside an Optional+Computed ancestor",
		},
		{
			// A required child of a *required* object is fine: the parent is
			// always present, so there is nothing the merge can contradict.
			name: "required inside required object",
			schema: schema.Schema{Attributes: map[string]schema.Attribute{
				"req": schema.SingleNestedAttribute{
					Required: true,
					Attributes: map[string]schema.Attribute{
						"inner": schema.StringAttribute{Required: true},
					},
				},
			}},
		},
		{
			// A computed-only subtree is server-owned; a required child there is
			// not a practitioner-facing contradiction.
			name: "required inside computed object",
			schema: schema.Schema{Attributes: map[string]schema.Attribute{
				"out": schema.SingleNestedAttribute{
					Computed: true,
					Attributes: map[string]schema.Attribute{
						"inner": schema.StringAttribute{Required: true},
					},
				},
			}},
		},
		{
			name: "attribute with no disposition",
			schema: schema.Schema{Attributes: map[string]schema.Attribute{
				"orphan": schema.StringAttribute{},
			}},
			want: "orphan is neither Required, Optional nor Computed",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := Lint(tc.schema)

			if tc.want == "" {
				if len(got) != 0 {
					t.Fatalf("expected a clean schema, got:\n  %s", strings.Join(got, "\n  "))
				}
				return
			}

			for _, p := range got {
				if strings.Contains(p, tc.want) {
					return
				}
			}
			t.Fatalf("expected a problem containing %q, got:\n  %s", tc.want, strings.Join(got, "\n  "))
		})
	}
}
