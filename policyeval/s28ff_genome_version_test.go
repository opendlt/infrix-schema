// Copyright 2026 The Infrix Authors
//
// Use of this source code is governed by an MIT-style
// license that can be found in the LICENSE file or at
// https://opensource.org/licenses/MIT.

package policyeval

import "testing"

// TestS28ffTheGenomeVersionGateIsAnOperandWithOneSemverComparison: genome::version_below is an appended operand with its name both ways, a
// condition over it compiles with its component and minimum as literals, and SemverLess orders numerically and refuses what is not a version.
func TestS28ffTheGenomeVersionGateIsAnOperandWithOneSemverComparison(t *testing.T) {
	src, ok := ResolveOperandSource("genome", "version_below")
	if !ok || src != OpGenomeVersionBelow || OperandSourceName(src) != "genome::version_below" || OperandNames()[src] != "genome::version_below" {
		t.Fatalf("genome::version_below resolves to %v (%v), named %q", src, ok, OperandSourceName(src))
	}
	if OpGenomeVersionBelow <= OpActorEmergencyAdmin {
		t.Fatalf("the operand is not appended: %d after %d", OpGenomeVersionBelow, OpActorEmergencyAdmin)
	}
	cc, err := CompileExpression(`genome::version_below("vault-core", "1.2.0")`)
	if err != nil {
		t.Fatal(err)
	}
	if len(cc.Operands) != 1 || cc.Operands[0].Source != OpGenomeVersionBelow || len(cc.Operands[0].Args) != 2 ||
		cc.Operands[0].Args[0] != "vault-core" || cc.Operands[0].Args[1] != "1.2.0" {
		t.Fatalf("the compiled condition reads %+v", cc.Operands)
	}
	for _, c := range []struct {
		v, min string
		less   bool
	}{
		{"1.2.0", "1.2.0", false}, {"1.1.9", "1.2.0", true}, {"1.10.0", "1.2.0", false}, {"v0.9.9", "1.0.0", true},
		{"2.0.0-rc.1", "2.0.0", false}, {"1.2.3+b", "1.2.4", true}, {"10.0.0", "9.99.99", false},
	} {
		got, err := SemverLess(c.v, c.min)
		if err != nil || got != c.less {
			t.Errorf("SemverLess(%q, %q) = %v, %v; want %v", c.v, c.min, got, err, c.less)
		}
	}
	for _, bad := range [][2]string{{"", "1.0.0"}, {"1.2", "1.0.0"}, {"1.x.0", "1.0.0"}, {"1.0.0", "latest"}, {"-1.0.0", "1.0.0"}} {
		if _, err := SemverLess(bad[0], bad[1]); err == nil {
			t.Errorf("SemverLess(%q, %q) answered: a gate that cannot read a version must refuse", bad[0], bad[1])
		}
	}
}
