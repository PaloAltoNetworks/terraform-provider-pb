// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package accessanddatarule

import "encoding/json"

// UrlPatterns is a []string that decodes both the plain strings GET returns and the
// {url, strictMode} objects a create or replace response echoes, collapsing both to patterns.
type UrlPatterns []string

func (u *UrlPatterns) UnmarshalJSON(b []byte) error {
	if len(b) == 0 || string(b) == "null" {
		*u = nil
		return nil
	}

	var patterns []string
	if err := json.Unmarshal(b, &patterns); err == nil {
		*u = patterns
		return nil
	}

	var objects []struct {
		URL string `json:"url"`
	}
	if err := json.Unmarshal(b, &objects); err != nil {
		return err
	}

	out := make([]string, 0, len(objects))
	for _, object := range objects {
		out = append(out, object.URL)
	}
	*u = out
	return nil
}
