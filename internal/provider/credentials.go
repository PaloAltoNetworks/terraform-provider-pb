// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"errors"
	"fmt"
	"os"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/provider/client"
)

// Production defaults, used when neither configuration nor environment names an
// endpoint.
const (
	DefaultEndpoint = "https://api.sase.paloaltonetworks.com/seb-api"
	DefaultAuthURL  = "https://auth.apps.paloaltonetworks.com/auth/v1/oauth2/access_token"
)

// ErrNoCredentials signals that a credential source had nothing to offer, so the
// chain falls through to the next one. Any other error means the source was
// configured but unusable and is preserved.
var ErrNoCredentials = errors.New("no credentials found")

// Credentials is a complete set of service-account OAuth2 credentials.
type Credentials struct {
	ClientID     string
	ClientSecret string
	TSGID        string
	Endpoint     string
	AuthURL      string
	AccessToken  string // pre-minted bearer token; skips the OAuth2 exchange (ephemeral envs)
	Source       string // which source supplied the secrets, for logging
}

// Complete reports whether a bearer token, or both the client ID and secret, are present.
func (c *Credentials) Complete() bool {
	return c.AccessToken != "" || (c.ClientID != "" && c.ClientSecret != "")
}

// Token returns the static access token when one was supplied, otherwise it
// performs the OAuth2 client-credentials exchange.
func (c *Credentials) Token(ctx context.Context) (string, error) {
	if c.AccessToken != "" {
		return c.AccessToken, nil
	}
	return client.FetchToken(ctx, c.AuthURL, c.ClientID, c.ClientSecret, c.TSGID)
}

// String returns a redacted representation. Credentials are logged by the
// provider on Configure, so the default struct formatting must never be
// reachable.
func (c *Credentials) String() string {
	return fmt.Sprintf("Credentials{Source: %q}", c.Source)
}

// GoString returns a redacted representation, for %#v.
func (c *Credentials) GoString() string { return c.String() }

// ChainError aggregates the sources tried during resolution.
type ChainError struct {
	Sources []string
}

func (ce *ChainError) Error() string {
	s := "Credential sources tried:\n"
	for _, src := range ce.Sources {
		s += "  - " + src + "\n"
	}
	return s
}

// Is reports true for ErrNoCredentials: every source fell through cleanly.
func (ce *ChainError) Is(err error) bool { return err == ErrNoCredentials }

// ResolveCredentials builds a credential set from configuration and environment.
//
// The secrets are resolved as a set — a client id from configuration is never
// paired with a secret from the environment, because a half-matched pair fails
// authentication in a way that is very hard to read. The non-secret values are
// resolved field by field, since mixing those is both harmless and useful.
func ResolveCredentials(ctx context.Context, clientID, clientSecret, tsgID, endpoint, authURL, accessToken string) (*Credentials, error) {
	creds := &Credentials{}
	var sources []string

	if clientID != "" && clientSecret != "" {
		creds.ClientID = clientID
		creds.ClientSecret = clientSecret
		creds.Source = "static config"
		sources = append(sources, "static config (client_id and client_secret present)")
	}

	if tok := firstNonEmpty(accessToken, os.Getenv("PB_ACCESS_TOKEN")); tok != "" {
		creds.AccessToken = tok
		creds.Source = "access token"
		sources = append(sources, "access token (access_token or PB_ACCESS_TOKEN)")
	}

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

	creds.TSGID = firstNonEmpty(tsgID, os.Getenv("PB_TSG_ID"))
	creds.Endpoint = firstNonEmpty(endpoint, os.Getenv("PB_ENDPOINT"))
	creds.AuthURL = firstNonEmpty(authURL, os.Getenv("PB_AUTH_URL"))

	if !creds.Complete() {
		sources = append(sources, "static config (incomplete)", "environment variables (incomplete)")
		return nil, &ChainError{Sources: sources}
	}

	_ = ctx
	return creds, nil
}

// ApplyDefaults fills in the endpoint and auth URL when nothing named them.
func ApplyDefaults(c *Credentials) {
	if c.Endpoint == "" {
		c.Endpoint = DefaultEndpoint
	}
	if c.AuthURL == "" {
		c.AuthURL = DefaultAuthURL
	}
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}
