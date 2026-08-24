// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

// Package provider wires the Terraform provider and authentication.
package provider

import (
	"context"
	"errors"
	"fmt"
	"os"
)

// ErrNoCredentials signals that a credential source had nothing to offer.
// The chain falls through to the next source. Any other error means the source
// was configured but unusable (e.g. invalid, missing) and is preserved.
var ErrNoCredentials = errors.New("no credentials found")

// Credentials holds a complete set of service-account OAuth2 credentials.
type Credentials struct {
	ClientID     string
	ClientSecret string
	TSGID        string
	Endpoint     string
	AuthURL      string
	Source       string // name of the source that supplied these (for logging)
}

// Complete checks whether both the client ID and secret are present.
func (c *Credentials) Complete() bool {
	return c.ClientID != "" && c.ClientSecret != ""
}

// String returns a redacted representation (never leaks secrets).
func (c *Credentials) String() string {
	return fmt.Sprintf("Credentials{Source: %q}", c.Source)
}

// GoString returns a redacted representation (never leaks secrets).
func (c *Credentials) GoString() string {
	return c.String()
}

// ChainError aggregates errors from all sources tried during credential resolution.
type ChainError struct {
	Sources []string // list of sources tried and why they failed
}

// Error formats the chain error as a user-friendly message.
func (ce *ChainError) Error() string {
	s := "Credential sources tried:\n"
	for _, src := range ce.Sources {
		s += "  - " + src + "\n"
	}
	return s
}

// Is returns true if err == ErrNoCredentials (for errors.Is checks).
// Only true when every source fell through cleanly — any hard error breaks the chain.
func (ce *ChainError) Is(err error) bool {
	return err == ErrNoCredentials
}

// ResolveCredentials builds a credential set from configuration, environment, and defaults.
// Precedence: static config > environment variables > defaults.
// Secrets (clientID + clientSecret) are resolved as a complete set.
// Non-secret values (endpoint, authURL, tsgID) are resolved field-by-field.
func ResolveCredentials(ctx context.Context, clientID, clientSecret, tsgID, endpoint, authURL string) (*Credentials, error) {
	creds := &Credentials{}
	var sources []string

	// Try static config first.
	if clientID != "" && clientSecret != "" {
		creds.ClientID = clientID
		creds.ClientSecret = clientSecret
		creds.Source = "static config"
		sources = append(sources, "static config (ClientID and ClientSecret present)")
	}

	// Fall back to environment variables.
	if !creds.Complete() {
		envID := os.Getenv("PB_CLIENT_ID")
		envSecret := os.Getenv("PB_CLIENT_SECRET")
		if envID != "" && envSecret != "" {
			creds.ClientID = envID
			creds.ClientSecret = envSecret
			creds.Source = "environment variables"
			sources = append(sources, "environment variables (PB_CLIENT_ID and PB_CLIENT_SECRET)")
		}
	}

	// Non-secret values are resolved field-by-field.
	if creds.TSGID == "" {
		if tsgID != "" {
			creds.TSGID = tsgID
		} else if envTSGID := os.Getenv("PB_TSG_ID"); envTSGID != "" {
			creds.TSGID = envTSGID
		}
	}

	if creds.Endpoint == "" {
		if endpoint != "" {
			creds.Endpoint = endpoint
		} else if envEndpoint := os.Getenv("PB_ENDPOINT"); envEndpoint != "" {
			creds.Endpoint = envEndpoint
		}
	}

	if creds.AuthURL == "" {
		if authURL != "" {
			creds.AuthURL = authURL
		} else if envAuthURL := os.Getenv("PB_AUTH_URL"); envAuthURL != "" {
			creds.AuthURL = envAuthURL
		}
	}

	// If secrets are incomplete, return the aggregated error.
	if !creds.Complete() {
		sources = append(sources, "static config (incomplete)", "environment variables (incomplete)")
		return nil, &ChainError{Sources: sources}
	}

	return creds, nil
}
