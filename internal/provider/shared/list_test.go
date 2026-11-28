// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package shared

import "testing"

func TestFiltersQuery(t *testing.T) {
	t.Parallel()

	q := Filters{
		Name:       "corp",
		UserEmails: []string{"ada@corp.example"},
		UserNames:  []string{"Ada", "Grace"},
	}.Query()

	if got, want := q.Encode(), "name=corp&userEmail=ada%40corp.example&userName=Ada&userName=Grace"; got != want {
		t.Errorf("query = %s, want %s", got, want)
	}
}
