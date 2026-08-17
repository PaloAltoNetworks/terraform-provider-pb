// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"fmt"
	"os"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/terraform"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/client"
)

// preCheck gates acceptance tests on required environment variables.
func preCheck(t *testing.T) {
	t.Helper()
	if os.Getenv("TF_ACC") == "" {
		t.Skip("TF_ACC not set — skipping acceptance tests")
	}
	for _, env := range []string{"PB_CLIENT_ID", "PB_CLIENT_SECRET", "PB_TSG_ID"} {
		if os.Getenv(env) == "" {
			t.Skipf("%s not set — skipping acceptance tests", env)
		}
	}
}

// apiClient builds a raw HTTP client for TestCheckDestroy and other helpers.
func apiClient(t *testing.T) *client.Client {
	t.Helper()
	ctx := context.TODO()
	creds, err := ResolveCredentials(
		ctx,
		"", "", "", "", "",
	)
	if err != nil {
		t.Fatalf("failed to resolve credentials: %v", err)
	}
	endpoint := creds.Endpoint
	if endpoint == "" {
		endpoint = "https://api.sase.paloaltonetworks.com/seb-api"
	}
	authURL := creds.AuthURL
	if authURL == "" {
		authURL = "https://auth.apps.paloaltonetworks.com/auth/v1/oauth2/access_token"
	}
	token, err := client.FetchToken(
		ctx, authURL, creds.ClientID, creds.ClientSecret, creds.TSGID,
	)
	if err != nil {
		t.Fatalf("failed to mint token: %v", err)
	}
	return client.New(endpoint, token)
}

// CheckDestroy returns a resource.TestCheckFunc that verifies deletion.
func CheckDestroy(resourceType string, idGetter func(rs *terraform.ResourceState) string, pathTemplate string) resource.TestCheckFunc {
	return func(s *terraform.State) error {
		c := apiClient((&testing.T{}) /* hack: no t available */)
		ctx := context.TODO()
		for _, rs := range s.RootModule().Resources {
			if rs.Type != resourceType {
				continue
			}
			id := idGetter(rs)
			_, err := c.Do(ctx, "GET", "/v1/users/"+id, nil)
			if err == client.ErrNotFound {
				continue // expected — deleted
			}
			if err != nil {
				return err
			}
			return fmt.Errorf("resource %s %s still exists", resourceType, id)
		}
		return nil
	}
}
