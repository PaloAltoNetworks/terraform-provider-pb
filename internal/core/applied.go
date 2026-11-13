// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package core

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
)

// A resource that plans from the server's dry run can skip it for a rule that has not changed since
// the last apply. It tells "has not changed" from two fingerprints kept in private state, a store
// the user never sees and Terraform saves only at an apply:
//
//   - AppliedConfigKey: the request the configuration asked for, written at apply. Read deletes it
//     when a refresh finds the rule changed outside Terraform.
//   - AppliedReadKey: the GET the state was last written from. Create and Update write it, and Read
//     keeps it current.
//
// A fingerprint is an optimization, so no operation fails because of one. A record that is missing or
// unreadable counts as no record, and a record that cannot be written is a warning: the cost is one
// more dry run, never a wrong plan.
const (
	AppliedConfigKey = "config_sha256"
	AppliedReadKey   = "read_sha256"
)

// PrivateGetter reads a provider's private state. The framework's private state, which tests cannot
// construct, satisfies it.
type PrivateGetter interface {
	GetKey(ctx context.Context, key string) ([]byte, diag.Diagnostics)
}

// PrivateSetter writes a provider's private state. A nil value removes the key.
type PrivateSetter interface {
	SetKey(ctx context.Context, key string, value []byte) diag.Diagnostics
}

// PrivateState reads and writes a provider's private state.
type PrivateState interface {
	PrivateGetter
	PrivateSetter
}

// hashOf is the sha256 of v's JSON. json.Marshal writes struct fields in declaration order and sorts
// map keys, so the same value hashes the same in every run and every provider process.
func hashOf(v any) (string, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

// RecordHash stores the fingerprint of v under key. Private state must be valid JSON, so the hash is
// stored as a JSON string.
func RecordHash(ctx context.Context, p PrivateSetter, key string, v any) diag.Diagnostics {
	hash, err := hashOf(v)
	if err != nil {
		return recordingWarning(key, err.Error())
	}
	value, err := json.Marshal(hash)
	if err != nil {
		return recordingWarning(key, err.Error())
	}
	return recordingFailed(key, p.SetKey(ctx, key, value))
}

// HashMatches reports whether the record under key is the fingerprint of v. A missing or unreadable
// record never matches.
func HashMatches(ctx context.Context, p PrivateGetter, key string, v any) bool {
	raw, _ := p.GetKey(ctx, key)
	if len(raw) == 0 {
		return false
	}
	var stored string
	if err := json.Unmarshal(raw, &stored); err != nil {
		return false
	}
	want, err := hashOf(v)
	return err == nil && stored == want
}

// UnchangedSinceApply is true when a dry run would only repeat the answer the last apply got: the
// request the configuration asks for is the one the last apply wrote (the record under key), and the
// plan is the state. A plan that equals the state is a plan of something that exists, so a create
// never skips.
//
// The plan alone cannot tell: a removed line changes the request while the plan stays equal to the
// state, because Terraform proposes the prior value for it. A record is missing after an import, and
// the refresh deletes it when the rule changed outside Terraform, so both dry-run. The plan differs
// from the state when a configured value changed outside Terraform, and when a plan runs without a
// refresh (terraform plan -refresh=false).
func UnchangedSinceApply(ctx context.Context, p PrivateGetter, key string, request any, plan, state tftypes.Value) bool {
	return HashMatches(ctx, p, key, request) && plan.Equal(state)
}

// AppliedKey is the key of the record base for one rule among several in a container: private state
// holds one record per key, and a container keeps one per rule, named by the rule's tf_name. A record
// of a rule that was removed stays behind and is never read again, since a rule that is new has no
// state to compare with.
func AppliedKey(base, name string) string { return base + "/" + name }

// ForgetHash removes the record under key.
func ForgetHash(ctx context.Context, p PrivateSetter, key string) diag.Diagnostics {
	return recordingFailed(key, p.SetKey(ctx, key, nil))
}

// recordingFailed turns the errors of a failed write into one warning.
func recordingFailed(key string, diags diag.Diagnostics) diag.Diagnostics {
	if !diags.HasError() {
		return nil
	}
	var details []string
	for _, d := range diags.Errors() {
		details = append(details, d.Detail())
	}
	return recordingWarning(key, strings.Join(details, "; "))
}

func recordingWarning(key, detail string) diag.Diagnostics {
	var diags diag.Diagnostics
	diags.AddWarning("Could not update a record kept in private state",
		"The next plan makes an extra dry run, and the plan itself is not affected. Record "+key+": "+detail)
	return diags
}
