// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package customizationrule

import (
	"encoding/json"
	"testing"
)

// Through json.Unmarshal on purpose: a Go literal never calls UnmarshalJSON,
// so a test that builds the struct directly would pass with the fixup deleted.
func TestAgentDetectionRestoredWhenAbsent(t *testing.T) {
	t.Parallel()

	var c InternalNetworkDetectionControl
	body := `{"action":"enabled","hostDetection":{"fqdn":"intranet.example.com"}}`
	if err := json.Unmarshal([]byte(body), &c); err != nil {
		t.Fatalf("unmarshal: %s", err)
	}
	if c.AgentDetection == nil {
		t.Fatal("agent_detection is nil; the API omits it when false and it must be restored")
	}
	if *c.AgentDetection {
		t.Errorf("agent_detection = true, want false")
	}
}

func TestAgentDetectionKeepsTrue(t *testing.T) {
	t.Parallel()

	var c InternalNetworkDetectionControl
	if err := json.Unmarshal([]byte(`{"action":"enabled","agentDetection":true}`), &c); err != nil {
		t.Fatalf("unmarshal: %s", err)
	}
	if c.AgentDetection == nil || !*c.AgentDetection {
		t.Errorf("agent_detection = %v, want true", c.AgentDetection)
	}
}

// An explicit false must survive too, not be re-derived.
func TestAgentDetectionKeepsExplicitFalse(t *testing.T) {
	t.Parallel()

	var c InternalNetworkDetectionControl
	if err := json.Unmarshal([]byte(`{"action":"enabled","agentDetection":false}`), &c); err != nil {
		t.Fatalf("unmarshal: %s", err)
	}
	if c.AgentDetection == nil || *c.AgentDetection {
		t.Errorf("agent_detection = %v, want false", c.AgentDetection)
	}
}

// The rest of the control must still decode; the fixup is not allowed to eat
// fields by recursing into itself.
func TestInternalNetworkDetectionDecodesEverythingElse(t *testing.T) {
	t.Parallel()

	var c InternalNetworkDetectionControl
	body := `{"action":"enabled","agentDetection":true,
	          "hostDetection":{"fqdn":"intranet.example.com","expectedIpAddresses":["10.0.0.1"]}}`
	if err := json.Unmarshal([]byte(body), &c); err != nil {
		t.Fatalf("unmarshal: %s", err)
	}
	if c.Action != "enabled" {
		t.Errorf("action = %q, want %q", c.Action, "enabled")
	}
	if c.HostDetection == nil {
		t.Fatal("host_detection is nil")
	}
	if c.HostDetection.Fqdn != "intranet.example.com" {
		t.Errorf("fqdn = %q", c.HostDetection.Fqdn)
	}
	if len(c.HostDetection.ExpectedIpAddresses) != 1 {
		t.Errorf("expected_ip_addresses = %v, want one entry", c.HostDetection.ExpectedIpAddresses)
	}
}

// With action "disabled" the API rejects agentDetection even as false, so a
// restored false would make imported configuration fail at the next apply.
func TestAgentDetectionNotRestoredWhenDisabled(t *testing.T) {
	t.Parallel()

	var c InternalNetworkDetectionControl
	if err := json.Unmarshal([]byte(`{"action":"disabled"}`), &c); err != nil {
		t.Fatalf("unmarshal: %s", err)
	}
	if c.AgentDetection != nil {
		t.Errorf("agent_detection = %v, want nil", *c.AgentDetection)
	}
}
