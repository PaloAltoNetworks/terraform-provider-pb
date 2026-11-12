// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package accessanddatarule

import (
	"encoding/json"
	"reflect"
	"testing"
)

func TestUrlPatternsDecodesBothShapes(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		json string
		want UrlPatterns
	}{
		{"plain strings from GET", `["*://a.test/*","https://b.test/*"]`, UrlPatterns{"*://a.test/*", "https://b.test/*"}},
		{"objects from a create or replace response", `[{"url":"*://a.test/*","strictMode":true}]`, UrlPatterns{"*://a.test/*"}},
		{"null", `null`, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var got UrlPatterns
			if err := json.Unmarshal([]byte(tt.json), &got); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("got %#v, want %#v", got, tt.want)
			}
		})
	}
}
