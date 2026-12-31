// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

// Package acctest holds the acceptance-test scaffolding every resource shares:
// credentials, the provider factories, and an out-of-band API client. The tests
// themselves are written out in each resource package, not run from here.
//
// It is separate from internal/core/testkit because it imports the provider
// registry, which imports every resource package. Acceptance tests therefore
// live in the external test package (package foo_test), while the unit
// assertions in testkit can be used from inside a resource package.
package acctest

import (
	"context"
	"os"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/providerserver"
	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
	"github.com/hashicorp/terraform-plugin-testing/helper/acctest"

	"github.com/PaloAltoNetworks/terraform-provider-prismabrowser/internal/provider"
	"github.com/PaloAltoNetworks/terraform-provider-prismabrowser/internal/provider/client"
)

// Environment variables the acceptance tests require beyond TF_ACC.
const (
	EnvClientID     = "PB_CLIENT_ID"
	EnvClientSecret = "PB_CLIENT_SECRET"
	EnvTSGID        = "PB_TSG_ID"

	// EnvUserIDs holds a comma-separated list of user ULIDs that exist in the
	// target tenant. The API validates membership, so tests cannot invent ids,
	// and hardcoding them would tie the suite to one tenant.
	EnvUserIDs = "PB_TEST_USER_IDS"
)

// ProviderFactories wires the provider under test into the test harness.
var ProviderFactories = map[string]func() (tfprotov6.ProviderServer, error){
	"prismabrowser": providerserver.NewProtocol6WithError(provider.New("test")()),
}

// PreCheck skips unless the environment can support a real API call.
func PreCheck(t *testing.T) {
	t.Helper()
	for _, env := range []string{EnvClientID, EnvClientSecret, EnvTSGID} {
		if os.Getenv(env) == "" {
			t.Skipf("%s not set — skipping acceptance test", env)
		}
	}
}

// RandName returns a randomised resource name.
//
// Randomising is not cosmetic. Creating an entity whose name already exists
// returns "400 VALIDATION_ERROR: failed to create local group", which says
// nothing about names, and it compounds with orphans left by a partially failed
// apply: every retry then hits the same error and looks like a fresh validation
// failure. A duplicate name comes back as a bare VALIDATION_ERROR, so randomised names
// avoid the collision rather than decoding it.
func RandName() string {
	return acctest.RandomWithPrefix("tf-acc-test")
}

// APIClient builds a raw API client for the checks that must bypass Terraform —
// CheckDestroy, the disappears case and the drift case — using the same
// environment the provider reads.
func APIClient(t *testing.T) *client.Client {
	t.Helper()
	c, err := apiClient(context.Background())
	if err != nil {
		t.Fatalf("building API client: %v", err)
	}
	return c
}

// apiClient is the non-fatal form, for CheckDestroy, which runs outside a *testing.T.
func apiClient(ctx context.Context) (*client.Client, error) {
	creds, err := provider.ResolveCredentials(ctx, "", "", "", "", "")
	if err != nil {
		return nil, err
	}
	provider.ApplyDefaults(creds)

	token, err := client.FetchToken(ctx, creds.AuthURL, creds.ClientID, creds.ClientSecret, creds.TSGID)
	if err != nil {
		return nil, err
	}
	return client.New(creds.Endpoint, token, ""), nil
}
