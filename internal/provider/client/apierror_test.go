// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package client_test

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/provider/client"
)

func serve(t *testing.T, status int, body string) *client.Client {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	return client.New(srv.URL, "token")
}

func TestDoReturnsATypedErrorWithTheAPICode(t *testing.T) {
	body := `{"error":{"code":"INCOMPLETE_ARRAY","message":"missing rules","details":{"missingRules":["r1"]}}}`
	c := serve(t, http.StatusBadRequest, body)

	raw, err := c.Do(t.Context(), "PUT", "/v1/policy/access-and-data/positions", map[string]any{})
	var apiErr *client.APIError
	if !errors.As(err, &apiErr) {
		t.Fatalf("want *client.APIError, got %T: %v", err, err)
	}
	if apiErr.Status != http.StatusBadRequest || apiErr.Code != "INCOMPLETE_ARRAY" || apiErr.Message != "missing rules" {
		t.Errorf("got %+v", apiErr)
	}
	if string(raw) != body {
		t.Errorf("the raw body must still be returned with the error, got %q", raw)
	}
	want := "PUT /v1/policy/access-and-data/positions -> 400: " + body
	if err.Error() != want {
		t.Errorf("the error text must not change.\ngot  %s\nwant %s", err.Error(), want)
	}
}

func TestDoKeepsAPlainBodyAsAnErrorWithoutACode(t *testing.T) {
	c := serve(t, http.StatusInternalServerError, "boom")
	_, err := c.Do(t.Context(), "GET", "/v1/x", nil)
	var apiErr *client.APIError
	if !errors.As(err, &apiErr) || apiErr.Code != "" || apiErr.Status != 500 {
		t.Fatalf("got %T %+v", err, err)
	}
	if !strings.HasSuffix(err.Error(), "-> 500: boom") {
		t.Errorf("got %q", err.Error())
	}
}

func TestDoStillReportsNotFoundAsErrNotFound(t *testing.T) {
	c := serve(t, http.StatusNotFound, `{"error":{"code":"NOT_FOUND"}}`)
	_, err := c.Do(t.Context(), "GET", "/v1/x", nil)
	if !errors.Is(err, client.ErrNotFound) {
		t.Fatalf("got %v", err)
	}
}
