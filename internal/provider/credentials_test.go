// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"testing"
)

func TestAccessTokenSkipsOAuth(t *testing.T) {
	t.Setenv("PB_CLIENT_ID", "")
	t.Setenv("PB_CLIENT_SECRET", "")
	t.Setenv("PB_ACCESS_TOKEN", "")

	creds, err := ResolveCredentials(context.Background(), "", "", "", "", "http://unreachable.invalid", "static")
	if err != nil {
		t.Fatalf("access token alone must be a complete credential set: %v", err)
	}
	tok, err := creds.Token(context.Background())
	if err != nil || tok != "static" {
		t.Fatalf("Token() = %q, %v; want the static token without any OAuth call", tok, err)
	}
}

func TestAccessTokenFromEnv(t *testing.T) {
	t.Setenv("PB_CLIENT_ID", "")
	t.Setenv("PB_CLIENT_SECRET", "")
	t.Setenv("PB_ACCESS_TOKEN", "from-env")

	creds, err := ResolveCredentials(context.Background(), "", "", "", "", "", "")
	if err != nil || creds.AccessToken != "from-env" {
		t.Fatalf("got %+v, %v; want PB_ACCESS_TOKEN picked up", creds, err)
	}
}

func TestNoCredentialsStillFails(t *testing.T) {
	t.Setenv("PB_CLIENT_ID", "")
	t.Setenv("PB_CLIENT_SECRET", "")
	t.Setenv("PB_ACCESS_TOKEN", "")

	if _, err := ResolveCredentials(context.Background(), "", "", "", "", "", ""); err == nil {
		t.Fatal("want an error when no credential source is present")
	}
}
