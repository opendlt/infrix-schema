// Copyright 2026 The Infrix Authors
//
// Use of this source code is governed by an MIT-style
// license that can be found in the LICENSE file or at
// https://opensource.org/licenses/MIT.

package intent

import (
	"reflect"
	"testing"
)

// TestEveryConstraintIsCounted (infrix-core L3328): setting each member of IntentConstraints, one at a time and then all together, moves
// Count by one each, so a member added to the type and not to Count turns this red; an intent with none counts 0.
func TestEveryConstraintIsCounted(t *testing.T) {
	if n := (IntentConstraints{}).Count(); n != 0 {
		t.Fatalf("an intent that sets no constraint counts %d", n)
	}
	var all IntentConstraints
	av := reflect.ValueOf(&all).Elem()
	for i := 0; i < av.NumField(); i++ {
		var one IntentConstraints
		setMember(t, reflect.ValueOf(&one).Elem().Field(i))
		setMember(t, av.Field(i))
		if n := one.Count(); n != 1 {
			t.Errorf("IntentConstraints.%s set alone counts %d; want 1", av.Type().Field(i).Name, n)
		}
	}
	if n := all.Count(); n != av.NumField() {
		t.Errorf("every constraint set counts %d; want %d", n, av.NumField())
	}
}

func setMember(t *testing.T, f reflect.Value) {
	t.Helper()
	switch f.Kind() {
	case reflect.Uint64:
		f.SetUint(7)
	case reflect.Int, reflect.Int64:
		f.SetInt(7)
	case reflect.Float64:
		f.SetFloat(0.5)
	case reflect.String:
		f.SetString("7")
	case reflect.Slice:
		f.Set(reflect.Append(f, reflect.ValueOf("x")))
	default:
		t.Fatalf("a constraint of kind %s: TestEveryConstraintIsCounted does not set it", f.Kind())
	}
}

// TestTheGoalsAssetCountIsItsSourceAndTargetAssets (L3328): intent::asset_count is the assets the goal names, source and target.
func TestTheGoalsAssetCountIsItsSourceAndTargetAssets(t *testing.T) {
	g := IntentGoal{SourceAssets: []AssetAmount{{}, {}}, TargetAssets: []AssetAmount{{}}}
	if n := g.AssetCount(); n != 3 {
		t.Fatalf("a goal naming two source assets and one target asset counts %d", n)
	}
	if n := (IntentGoal{}).AssetCount(); n != 0 {
		t.Fatalf("a goal naming no asset counts %d", n)
	}
}
