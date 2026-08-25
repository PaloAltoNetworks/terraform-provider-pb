// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"fmt"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/attr"

	dsgen "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/datasource_device_group"
	dsgens "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/datasource_device_groups"
	rgen "github.com/PaloAltoNetworks/terraform-provider-pb/internal/generated/resource_device_group"
)

// The device-posture tree is converted three times — once per generated package
// — because each declares its own copy of all 57 types and a value built for one
// cannot be placed inside another. See device_group_ds_attributes.go.
//
// Those three copies are only equivalent while the packages stay structurally
// identical. This asserts exactly that: if codegen makes them diverge, this
// fails naming the attribute path, rather than the conversions silently mapping
// the wrong shape somewhere deep in the tree.
//
// Note this cannot use attr.Type.Equal. Equal compares Go type identity, and
// rgen.BrandsType and dsgen.BrandsType are different Go types by construction —
// that is the whole reason three copies exist. The comparison has to be
// structural: same attribute names, same nesting, same leaf types, regardless of
// which package the wrapper came from.
func TestDeviceGroupGeneratedTypesMatch(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	resource := rgen.AttributesValue{}.AttributeTypes(ctx)
	single := dsgen.AttributesValue{}.AttributeTypes(ctx)
	plural := dsgens.AttributesValue{}.AttributeTypes(ctx)

	if len(resource) == 0 {
		t.Fatal("resource attributes tree is empty; the comparison would be vacuous")
	}
	t.Logf("comparing %d top-level posture checks across three packages", len(resource))

	compareAttrTypes(t, "attributes", resource, single, "resource", "datasource_device_group")
	compareAttrTypes(t, "attributes", resource, plural, "resource", "datasource_device_groups")
}

func compareAttrTypes(t *testing.T, path string, want, got map[string]attr.Type, wantPkg, gotPkg string) {
	t.Helper()

	for name, wantType := range want {
		gotType, ok := got[name]
		if !ok {
			t.Errorf("%s.%s: present in %s, missing from %s", path, name, wantPkg, gotPkg)
			continue
		}
		compareType(t, path+"."+name, wantType, gotType, wantPkg, gotPkg)
	}
	for name := range got {
		if _, ok := want[name]; !ok {
			t.Errorf("%s.%s: present in %s, missing from %s", path, name, gotPkg, wantPkg)
		}
	}
}

// compareType compares two types structurally, descending through objects and
// lists and comparing only leaves by name.
func compareType(t *testing.T, path string, want, got attr.Type, wantPkg, gotPkg string) {
	t.Helper()

	wantObj, wantIsObj := want.(attr.TypeWithAttributeTypes)
	gotObj, gotIsObj := got.(attr.TypeWithAttributeTypes)
	if wantIsObj != gotIsObj {
		t.Errorf("%s: %s is an object=%v, %s is an object=%v", path, wantPkg, wantIsObj, gotPkg, gotIsObj)
		return
	}
	if wantIsObj {
		compareAttrTypes(t, path, wantObj.AttributeTypes(), gotObj.AttributeTypes(), wantPkg, gotPkg)
		return
	}

	wantList, wantIsList := want.(attr.TypeWithElementType)
	gotList, gotIsList := got.(attr.TypeWithElementType)
	if wantIsList != gotIsList {
		t.Errorf("%s: %s is a collection=%v, %s is a collection=%v", path, wantPkg, wantIsList, gotPkg, gotIsList)
		return
	}
	if wantIsList {
		compareType(t, path+"[]", wantList.ElementType(), gotList.ElementType(), wantPkg, gotPkg)
		return
	}

	// A leaf: compare by name, which is package-independent for the primitives.
	if fmt.Sprint(want) != fmt.Sprint(got) {
		t.Errorf("%s: %s has %s, %s has %s", path, wantPkg, want, gotPkg, got)
	}
}
