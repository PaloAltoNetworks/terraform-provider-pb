// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/client"
	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/provider/shared"
)

// Section paths, one per policy family. The four families share the same request
// and response schemas, so only the base path varies.
const (
	securitySectionPath      = "/v1/policy/security/sections"
	signInSectionPath        = "/v1/policy/sign-in/sections"
	customizationSectionPath = "/v1/policy/customization/sections"
	accessAndDataSectionPath = "/v1/policy/access-and-data/sections"
)

// sectionClient talks to one family's section endpoints. base is that family's
// collection path.
type sectionClient struct {
	http *client.Client
	base string
}

// CreateSection returns the full object: POST answers with SectionDetailed
// rather than a bare id, so no read-back is needed.
func (c sectionClient) CreateSection(ctx context.Context, body sectionCreateBody) (sectionAPIResponse, error) {
	var out sectionAPIResponse
	raw, err := c.http.Do(ctx, "POST", c.base, body)
	if err != nil {
		return out, err
	}
	return out, shared.Decode(raw, &out)
}

func (c sectionClient) GetSection(ctx context.Context, id string) (sectionAPIResponse, error) {
	var out sectionAPIResponse
	raw, err := c.http.Do(ctx, "GET", c.base+"/"+id, nil)
	if err != nil {
		return out, err
	}
	return out, shared.Decode(raw, &out)
}

// UpdateSection uses PATCH, not PUT. The PUT body (SectionUpdateRequest) accepts
// only name, while PATCH accepts name and positioning — and a move is an update,
// so PUT alone cannot express one. PATCH returns no body, so callers re-read.
func (c sectionClient) UpdateSection(ctx context.Context, id string, body sectionPatchBody) error {
	_, err := c.http.Do(ctx, "PATCH", c.base+"/"+id, body)
	return err
}

func (c sectionClient) DeleteSection(ctx context.Context, id string) error {
	_, err := c.http.Do(ctx, "DELETE", c.base+"/"+id, nil)
	return err
}
