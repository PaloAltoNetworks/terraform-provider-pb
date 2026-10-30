// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package usergroup

import (
	"errors"
	"strings"
	"testing"
)

func TestExplain(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name, api, want string
	}{
		{"duplicate name", `POST /v1/user-groups -> 400: {"message":"failed to create local group"}`, "already used"},
		{"unknown user", `PUT /v1/user-groups/g1 -> 400: {"message":"failed to findExistentUsers"}`, "not a user in this tenant"},
	} {
		got := explain(errors.New(tc.api)).Error()
		if !strings.Contains(got, tc.api) || !strings.Contains(got, tc.want) {
			t.Errorf("%s: explain = %q, want the API text kept and %q added", tc.name, got, tc.want)
		}
	}

	other := errors.New("boom")
	if got := explain(other); got != other {
		t.Errorf("explain(%v) = %v, want the same error back", other, got)
	}
}
