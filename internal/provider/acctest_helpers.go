// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/client"
)

// Environment variables the acceptance tests require beyond TF_ACC.
const (
	envClientID     = "PB_CLIENT_ID"
	envClientSecret = "PB_CLIENT_SECRET"
	envTSGID        = "PB_TSG_ID"

	// envUserIDs holds a comma-separated list of at least two user ULIDs that
	// exist in the target tenant. The API validates group membership, so tests
	// cannot invent ids, and hardcoding them would tie the suite to one tenant.
	envUserIDs = "PB_TEST_USER_IDS"
)

// preCheck skips unless the environment can support a real API call.
func preCheck(t *testing.T) {
	t.Helper()
	for _, env := range []string{envClientID, envClientSecret, envTSGID} {
		if os.Getenv(env) == "" {
			t.Skipf("%s not set — skipping acceptance test", env)
		}
	}
}

// testUserIDs returns the user ULIDs to use for membership, skipping when the
// caller has not supplied at least the requested number.
func testUserIDs(t *testing.T, n int) []string {
	t.Helper()
	raw := os.Getenv(envUserIDs)
	if raw == "" {
		t.Skipf("%s not set — skipping acceptance test", envUserIDs)
	}
	ids := strings.Split(raw, ",")
	for i := range ids {
		ids[i] = strings.TrimSpace(ids[i])
	}
	if len(ids) < n {
		t.Skipf("%s needs at least %d ids, got %d", envUserIDs, n, len(ids))
	}
	return ids[:n]
}

// hclStringList renders a Go slice as an HCL list literal.
func hclStringList(ids []string) string {
	quoted := make([]string, len(ids))
	for i, id := range ids {
		quoted[i] = fmt.Sprintf("%q", id)
	}
	return "[" + strings.Join(quoted, ", ") + "]"
}

// testAccClient builds a raw API client for out-of-band checks (CheckDestroy and
// the _disappears tests), using the same environment the provider reads.
func testAccClient(t *testing.T) *client.Client {
	t.Helper()
	ctx := context.Background()

	creds, err := ResolveCredentials(ctx, "", "", "", "", "")
	if err != nil {
		t.Fatalf("resolving credentials: %v", err)
	}
	if creds.Endpoint == "" {
		creds.Endpoint = "https://api.sase.paloaltonetworks.com/seb-api"
	}
	if creds.AuthURL == "" {
		creds.AuthURL = "https://auth.apps.paloaltonetworks.com/auth/v1/oauth2/access_token"
	}

	token, err := client.FetchToken(ctx, creds.AuthURL, creds.ClientID, creds.ClientSecret, creds.TSGID)
	if err != nil {
		t.Fatalf("minting token: %v", err)
	}
	return client.New(creds.Endpoint, token)
}
