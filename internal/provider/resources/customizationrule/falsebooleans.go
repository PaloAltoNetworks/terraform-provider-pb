// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package customizationrule

import "encoding/json"

// internal_network_detection.agent_detection is returned only when it is true.
// Sent as false it comes back absent, and state would hold null against a
// configuration that says false — the apply then fails with
// "was cty.False, but now null". TW-61038: the API should return it as stored.
//
// Only under action "enabled": with "disabled" the API rejects agentDetection
// even as false, so a restored false would make imported config unappliable.
func (c *InternalNetworkDetectionControl) UnmarshalJSON(b []byte) error {
	type plain InternalNetworkDetectionControl // avoids recursing into this method
	var v plain
	if err := json.Unmarshal(b, &v); err != nil {
		return err
	}
	*c = InternalNetworkDetectionControl(v)
	if c.Action == "enabled" && c.AgentDetection == nil {
		falseValue := false
		c.AgentDetection = &falseValue
	}
	return nil
}
