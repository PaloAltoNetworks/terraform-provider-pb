// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package accessanddatarule_test

import (
	"testing"

	"github.com/hashicorp/terraform-plugin-go/tftypes"

	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/core"
)

func stringList(values ...string) tftypes.Value {
	elems := make([]tftypes.Value, 0, len(values))
	for _, v := range values {
		elems = append(elems, tftypes.NewValue(tftypes.String, v))
	}
	return tftypes.NewValue(tftypes.List{ElementType: tftypes.String}, elems)
}

func listObject(list tftypes.Value) tftypes.Value {
	typ := tftypes.Object{AttributeTypes: map[string]tftypes.Type{"web_classifications": tftypes.List{ElementType: tftypes.String}}}
	return tftypes.NewValue(typ, map[string]tftypes.Value{"web_classifications": list})
}

// Reconcile is called with the planned, resolved (write response or dry run) and read (GET) values of a
// list attribute. The matrix is server behaviour x config order x configured or not.
func TestReconcileWebClassificationsOrder(t *testing.T) {
	t.Parallel()

	getOrder := stringList("Military", "WebHosting", "AICodeAssistant")
	sentOrder := stringList("WebHosting", "AICodeAssistant", "Military")

	cases := []struct {
		name     string
		planned  tftypes.Value
		resolved tftypes.Value
		read     tftypes.Value
		want     tftypes.Value
	}{
		{
			name:     "unsorted server, config order differs from GET, configured",
			planned:  sentOrder,
			resolved: sentOrder,
			read:     getOrder,
			want:     getOrder,
		},
		{
			name:     "sorted server, config order differs from GET, configured",
			planned:  sentOrder,
			resolved: getOrder,
			read:     getOrder,
			want:     sentOrder,
		},
		{
			name:     "unsorted server, config order equals GET, configured",
			planned:  getOrder,
			resolved: getOrder,
			read:     getOrder,
			want:     getOrder,
		},
		{
			name:     "sorted server, config order equals GET, configured",
			planned:  getOrder,
			resolved: getOrder,
			read:     getOrder,
			want:     getOrder,
		},
		{
			name:     "unconfigured: plan was taken from an unsorted dry run, GET differs",
			planned:  sentOrder,
			resolved: sentOrder,
			read:     getOrder,
			want:     getOrder,
		},
		{
			name:     "unconfigured: plan was taken from a sorted dry run",
			planned:  getOrder,
			resolved: getOrder,
			read:     getOrder,
			want:     getOrder,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := core.Reconcile(listObject(tc.planned), listObject(tc.resolved), listObject(tc.read))
			if err != nil {
				t.Fatal(err)
			}
			if want := listObject(tc.want); !got.Equal(want) {
				t.Errorf("Reconcile = %v, want %v", got, want)
			}
			plannedMatches := got.Equal(listObject(tc.planned))
			t.Logf("state equals the plan: %v (Terraform reports an inconsistent result when this is false after an apply)", plannedMatches)
		})
	}
}
