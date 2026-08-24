// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"fmt"
	"testing"
)

func TestResolveCredentials_StaticConfig(t *testing.T) {
	creds, err := ResolveCredentials(
		context.Background(),
		"test-id",
		"test-secret",
		"123456",
		"https://api.example.com",
		"https://auth.example.com",
	)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if creds.ClientID != "test-id" || creds.ClientSecret != "test-secret" {
		t.Errorf("credentials mismatch: got %s / %s", creds.ClientID, creds.ClientSecret)
	}
	if creds.Source != "static config" {
		t.Errorf("expected source 'static config', got %q", creds.Source)
	}
}

func TestResolveCredentials_EnvironmentFallback(t *testing.T) {
	t.Setenv("PB_CLIENT_ID", "env-id")
	t.Setenv("PB_CLIENT_SECRET", "env-secret")
	t.Setenv("PB_TSG_ID", "789")

	creds, err := ResolveCredentials(context.Background(), "", "", "", "", "")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if creds.ClientID != "env-id" || creds.ClientSecret != "env-secret" {
		t.Errorf("credentials mismatch: got %s / %s", creds.ClientID, creds.ClientSecret)
	}
	if creds.TSGID != "789" {
		t.Errorf("expected tsg_id '789', got %q", creds.TSGID)
	}
	if creds.Source != "environment variables" {
		t.Errorf("expected source 'environment variables', got %q", creds.Source)
	}
}

func TestResolveCredentials_ConfigBeatsEnv(t *testing.T) {
	t.Setenv("PB_CLIENT_ID", "env-id")
	t.Setenv("PB_CLIENT_SECRET", "env-secret")

	creds, err := ResolveCredentials(
		context.Background(),
		"config-id",
		"config-secret",
		"",
		"",
		"",
	)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if creds.ClientID != "config-id" || creds.ClientSecret != "config-secret" {
		t.Errorf("config should beat env: got %s / %s", creds.ClientID, creds.ClientSecret)
	}
	if creds.Source != "static config" {
		t.Errorf("expected source 'static config', got %q", creds.Source)
	}
}

func TestResolveCredentials_Incomplete(t *testing.T) {
	// The resolver falls back to the environment, so a real PB_* in the caller's
	// shell would satisfy the chain and mask the case under test.
	clearPBEnv(t)

	// Only client_id, no secret.
	_, err := ResolveCredentials(
		context.Background(),
		"only-id",
		"",
		"",
		"",
		"",
	)
	if err == nil {
		t.Fatal("expected error for incomplete credentials")
	}
	if !is(err, ErrNoCredentials) {
		t.Errorf("expected ErrNoCredentials, got %T: %v", err, err)
	}
}

func TestResolveCredentials_NonSecretFieldByField(t *testing.T) {
	t.Setenv("PB_TSG_ID", "env-tsg")
	t.Setenv("PB_ENDPOINT", "https://env.example.com")

	creds, err := ResolveCredentials(
		context.Background(),
		"static-id",
		"static-secret",
		"config-tsg", // static config wins
		"",           // falls back to env
		"",
	)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if creds.TSGID != "config-tsg" {
		t.Errorf("expected config-tsg, got %q", creds.TSGID)
	}
	if creds.Endpoint != "https://env.example.com" {
		t.Errorf("expected env endpoint, got %q", creds.Endpoint)
	}
}

func TestCredentials_String(t *testing.T) {
	creds := &Credentials{
		ClientID:     "secret-id",
		ClientSecret: "secret-secret",
		Source:       "test",
	}
	s := creds.String()
	if s != fmt.Sprintf("Credentials{Source: %q}", "test") {
		t.Errorf("String() should not leak secrets: %s", s)
	}
	// Verify the actual secret is NOT in the string.
	if contains(s, "secret-secret") {
		t.Error("String() leaked the client secret")
	}
}

func TestCredentials_GoString(t *testing.T) {
	creds := &Credentials{
		ClientSecret: "super-secret-value",
		Source:       "env",
	}
	s := creds.GoString()
	if contains(s, "super-secret-value") {
		t.Error("GoString() leaked the client secret")
	}
}

func TestChainError_Is(t *testing.T) {
	ce := &ChainError{Sources: []string{"source1", "source2"}}
	if !is(ce, ErrNoCredentials) {
		t.Error("ChainError should satisfy errors.Is(ErrNoCredentials)")
	}
}

// Helper: check if one string contains another (case-sensitive).
func contains(haystack, needle string) bool {
	for i := 0; i <= len(haystack)-len(needle); i++ {
		if haystack[i:i+len(needle)] == needle {
			return true
		}
	}
	return false
}

// Helper: simulate errors.Is for testing (without importing errors).
func is(err error, target error) bool {
	if err == target {
		return true
	}
	type isError interface {
		Is(error) bool
	}
	if x, ok := err.(isError); ok {
		return x.Is(target)
	}
	return false
}

// clearPBEnv blanks every PB_* variable for the duration of a test, so a resolver
// test asserts on its arguments rather than on the developer's shell.
func clearPBEnv(t *testing.T) {
	t.Helper()
	for _, k := range []string{
		"PB_CLIENT_ID", "PB_CLIENT_SECRET", "PB_TSG_ID", "PB_ENDPOINT", "PB_AUTH_URL",
	} {
		t.Setenv(k, "")
	}
}
