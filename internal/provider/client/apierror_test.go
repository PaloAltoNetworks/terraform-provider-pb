// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package client_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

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

// gateway answers each request with the next status of statuses, and the last one for the rest.
func gateway(t *testing.T, statuses ...int) (*client.Client, *int) {
	t.Helper()
	count := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		status := statuses[min(count, len(statuses)-1)]
		count++
		w.WriteHeader(status)
		_, _ = w.Write([]byte(`{"fault":{"faultstring":"Unexpected EOF at target"}}`))
	}))
	t.Cleanup(srv.Close)
	c := client.New(srv.URL, "token")
	c.RetryDelay = time.Millisecond
	return c, &count
}

func TestDoRetriesAGatewayErrorOnAGet(t *testing.T) {
	c, count := gateway(t, 502, 504, 200)
	if _, err := c.Do(t.Context(), "GET", "/v1/x", nil); err != nil {
		t.Fatalf("a GET that succeeds on the third try is a success: %v", err)
	}
	if *count != 3 {
		t.Errorf("got %d requests, want 3", *count)
	}
}

func TestDoRetriesADryRun(t *testing.T) {
	c, count := gateway(t, 502, 200)
	if _, err := c.Do(t.Context(), "POST", "/v1/policy/access-and-data/rules?dryRun=true", map[string]any{"name": "a"}); err != nil {
		t.Fatal(err)
	}
	if *count != 2 {
		t.Errorf("got %d requests, want 2: a dry run changes nothing and may be sent again", *count)
	}
}

// A 503 is retried like a 502, and each wait is twice the one before: with 30ms, 30ms and then 60ms.
// A sleep is never shorter than asked, so the lower bound does not make the test flaky.
func TestDoRetriesAServiceUnavailableWithWaitsThatDouble(t *testing.T) {
	c, count := gateway(t, 503, 503, 200)
	c.RetryDelay = 30 * time.Millisecond
	start := time.Now()
	if _, err := c.Do(t.Context(), "GET", "/v1/x", nil); err != nil {
		t.Fatalf("a GET that succeeds on the third try is a success: %v", err)
	}
	if *count != 3 {
		t.Errorf("got %d requests, want 3", *count)
	}
	if waited := time.Since(start); waited < 90*time.Millisecond {
		t.Errorf("the waits are 30ms and 60ms, got %v in all", waited)
	}
}

func TestDoNeverRetriesAWrite(t *testing.T) {
	for _, method := range []string{"POST", "PUT", "PATCH", "DELETE"} {
		c, count := gateway(t, 502, 200)
		_, err := c.Do(t.Context(), method, "/v1/policy/access-and-data/rules", map[string]any{"name": "a"})
		var apiErr *client.APIError
		if !errors.As(err, &apiErr) || apiErr.Status != 502 || *count != 1 {
			t.Errorf("%s: a write the gateway may have passed on is not sent again: got %v after %d requests", method, err, *count)
		}
	}
}

func TestDoGivesUpOnAGatewayErrorThatStays(t *testing.T) {
	c, count := gateway(t, 502)
	_, err := c.Do(t.Context(), "GET", "/v1/x", nil)
	var apiErr *client.APIError
	if !errors.As(err, &apiErr) || apiErr.Status != 502 || *count != 3 {
		t.Errorf("want the 502 after 3 requests, got %v after %d", err, *count)
	}
}

func TestDoDoesNotRetryOtherErrors(t *testing.T) {
	for _, status := range []int{400, 404, 409, 500} {
		c, count := gateway(t, status, 200)
		_, _ = c.Do(t.Context(), "GET", "/v1/x", nil)
		if *count != 1 {
			t.Errorf("%d must not be retried, got %d requests", status, *count)
		}
	}
}

func TestDoStopsRetryingWhenTheContextEnds(t *testing.T) {
	c, count := gateway(t, 502)
	c.RetryDelay = time.Hour
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	_, err := c.Do(ctx, "GET", "/v1/x", nil)
	if !errors.Is(err, context.DeadlineExceeded) || *count != 1 {
		t.Errorf("got %v after %d requests", err, *count)
	}
}
