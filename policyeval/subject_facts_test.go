// Copyright 2026 The Infrix Authors
//
// Use of this source code is governed by an MIT-style
// license that can be found in the LICENSE file or at
// https://opensource.org/licenses/MIT.

package policyeval

import (
	"strings"
	"testing"
)

// TestTheSubjectAnswersTheIntentFactsItCarries (infrix-core L3328): intent::goal_type, asset_count and constraint_count answer the facts the
// subject carries, through the one Resolve body the node's admission context and the verifier share; a subject that does not carry one
// refuses it by name (handled, with an error), never answers 0 or "".
func TestTheSubjectAnswersTheIntentFactsItCarries(t *testing.T) {
	two, zero := uint64(2), uint64(0)
	s := &Subject{Actor: "acc://a.acme", GoalType: "CONTRACT_CALL", AssetCount: &two, ConstraintCount: &zero}
	for op, want := range map[OperandSource]any{OpIntentGoalType: "CONTRACT_CALL", OpIntentAssetCount: float64(2), OpIntentConstraintCount: float64(0)} {
		v, handled, err := s.Resolve(op, nil)
		if !handled || err != nil || v != want {
			t.Errorf("%s = %v, %t, %v; want %v", OperandSourceName(op), v, handled, err, want)
		}
	}
	bare := &Subject{Actor: "acc://a.acme"}
	for _, op := range []OperandSource{OpIntentGoalType, OpIntentAssetCount, OpIntentConstraintCount} {
		v, handled, err := bare.Resolve(op, nil)
		if !handled || err == nil || !strings.Contains(err.Error(), OperandSourceName(op)) {
			t.Errorf("%s over a subject that carries no intent facts = %v, %t, %v; want a refusal naming it", OperandSourceName(op), v, handled, err)
		}
	}
	// a rule over them decides through the evaluator body the verifier re-runs
	doc := &PolicyDocument{ID: "facts", Name: "facts", Type: "intent:preconditions", Version: 1, DefaultEffect: EffectDeny,
		Rules: []DocumentRule{{ID: "call", Priority: 1, Condition: `intent::goal_type() == "CONTRACT_CALL" AND intent::asset_count() <= 2 AND intent::constraint_count() == 0`,
			Effect: EffectAllow, Enabled: true}}}
	if out, err := doc.Decide(&SubjectOnlyContext{Subject: *s}); err != nil || !out.Allowed() {
		t.Fatalf("a rule over the carried facts: %+v, %v; want allow", out, err)
	}
	if _, err := doc.Decide(&SubjectOnlyContext{Subject: *bare}); err == nil {
		t.Fatal("a rule over facts the subject does not carry was decided; want it undecidable")
	}
}
