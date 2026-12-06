// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package client

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestDoReturnsAStatusError(t *testing.T) {
	t.Parallel()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "dataIn.active must be true", http.StatusBadRequest)
	}))
	defer srv.Close()

	c := &Client{BaseURL: srv.URL, HTTP: srv.Client()}
	_, err := c.Do(context.Background(), http.MethodPost, "/v1/things", map[string]string{})

	var se *StatusError
	if !errors.As(err, &se) {
		t.Fatalf("err = %v (%T), want a *StatusError", err, err)
	}
	if se.StatusCode != http.StatusBadRequest {
		t.Errorf("StatusCode = %d, want 400", se.StatusCode)
	}
	want := "POST /v1/things -> 400: dataIn.active must be true\n"
	if err.Error() != want {
		t.Errorf("message = %q, want %q (the text callers and tests already match on)", err.Error(), want)
	}
}

func TestIsRejection(t *testing.T) {
	t.Parallel()

	status := func(code int) error { return &StatusError{Method: "POST", Path: "/p", StatusCode: code} }

	for _, tc := range []struct {
		name string
		err  error
		want bool
	}{
		{"validation", status(http.StatusBadRequest), true},
		{"unprocessable", status(http.StatusUnprocessableEntity), true},
		{"conflict", status(http.StatusConflict), true},
		{"wrapped rejection", fmt.Errorf("dry run: %w", status(http.StatusBadRequest)), true},

		// Not a verdict on the request.
		{"unauthorized", status(http.StatusUnauthorized), false},
		{"forbidden", status(http.StatusForbidden), false},
		{"request timeout", status(http.StatusRequestTimeout), false},
		{"throttled", status(http.StatusTooManyRequests), false},
		{"server error", status(http.StatusInternalServerError), false},
		{"bad gateway", status(http.StatusBadGateway), false},
		{"transport error", errors.New("dial tcp: connection refused"), false},
		{"not found", ErrNotFound, false},
		{"nil", nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := IsRejection(tc.err); got != tc.want {
				t.Errorf("IsRejection(%v) = %v, want %v", tc.err, got, tc.want)
			}
		})
	}
}

// The auth server reads grant_type and scope from the form body only.
func TestFetchTokenSendsAFormBody(t *testing.T) {
	t.Parallel()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.RawQuery != "" {
			t.Errorf("query string = %q, want none", r.URL.RawQuery)
		}
		if err := r.ParseForm(); err != nil {
			t.Fatalf("parsing form: %v", err)
		}
		if got := r.PostForm.Get("grant_type"); got != "client_credentials" {
			t.Errorf("grant_type = %q", got)
		}
		if got := r.PostForm.Get("scope"); got != "tsg_id:123" {
			t.Errorf("scope = %q", got)
		}
		if id, secret, _ := r.BasicAuth(); id != "id" || secret != "secret" {
			t.Errorf("basic auth = %q:%q", id, secret)
		}
		fmt.Fprint(w, `{"access_token": "token"}`)
	}))
	defer srv.Close()

	token, err := FetchToken(context.Background(), srv.URL, "id", "secret", "123")
	if err != nil {
		t.Fatalf("FetchToken: %v", err)
	}
	if token != "token" {
		t.Errorf("token = %q", token)
	}
}
