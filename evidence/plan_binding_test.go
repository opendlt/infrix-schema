// Copyright 2026 The Infrix Authors
//
// Use of this source code is governed by an MIT-style
// license that can be found in the LICENSE file or at
// https://opensource.org/licenses/MIT.

package evidence

import (
	"encoding/hex"
	"testing"
)

// s28dkNoFactsPlanHash is the plan hash of TestThePlanHashBindsTheIntentFacts' evaluations (no intent facts), as BindPlanHash computed it at
// infrix-schema b5ba870, before subjects carried the intent's facts.
const s28dkNoFactsPlanHash = "e4d77c8af16f2e6bc8b81f903649ccc87eb1638072b3e1604a573ac3eea938ad"

// s28dkFactsPlanHash is the plan hash of the same evaluations with the first subject carrying the intent's facts (goal type CONTRACT_CALL,
// asset count 2, constraint count 3). Both vectors are shared byte-identical with infrix-core (pkg/evidence) and infrix-verify (verifykit),
// and were reproduced by an independent re-implementation of the binding outside Go.
const s28dkFactsPlanHash = "ceedcaf35eaac52d885dc485ff1430e7dab8cdf90b6130cae6454da2253c174c"

// TestThePlanHashBindsEverySubjectField (brief 28bu row 2): with evaluations the plan hash differs from the content hash, and changing any
// subject field, the policy, the scope, the type or the order of the evaluations changes it; with none it is the content hash.
func TestThePlanHashBindsEverySubjectField(t *testing.T) {
	content := [32]byte{1, 2, 3}
	if BindPlanHash(content, nil) != content {
		t.Fatal("a plan governed under no evaluation must keep its content hash")
	}
	amt := 10.0
	base := func() []PolicyEvaluation {
		a := amt
		return []PolicyEvaluation{
			{PolicyType: "escrow:release", ScopeKey: "global", Policy: PolicyRef{Hash: [32]byte{9}}, Subject: PolicySubject{Actor: "acc://a", Contract: "acc://c", Function: "release", BlockHeight: 7, Amount: &a}},
			{PolicyType: "system:authorization", ScopeKey: "global", Policy: PolicyRef{Hash: [32]byte{8}}, Subject: PolicySubject{Actor: "acc://a", BlockHeight: 7}},
		}
	}
	want := BindPlanHash(content, base())
	if want == content {
		t.Fatal("a plan governed under evaluations kept its bare content hash")
	}
	if BindPlanHash(content, base()) != want {
		t.Fatal("the binding is not deterministic")
	}
	other := 11.0
	for name, mut := range map[string]func(e []PolicyEvaluation) []PolicyEvaluation{
		"actor":     func(e []PolicyEvaluation) []PolicyEvaluation { e[0].Subject.Actor = "acc://b"; return e },
		"contract":  func(e []PolicyEvaluation) []PolicyEvaluation { e[0].Subject.Contract = "acc://d"; return e },
		"function":  func(e []PolicyEvaluation) []PolicyEvaluation { e[0].Subject.Function = "refund"; return e },
		"height":    func(e []PolicyEvaluation) []PolicyEvaluation { e[0].Subject.BlockHeight = 8; return e },
		"amount":    func(e []PolicyEvaluation) []PolicyEvaluation { e[0].Subject.Amount = &other; return e },
		"no amount": func(e []PolicyEvaluation) []PolicyEvaluation { e[0].Subject.Amount = nil; return e },
		"policy":    func(e []PolicyEvaluation) []PolicyEvaluation { e[0].Policy.Hash[0] ^= 1; return e },
		"scope":     func(e []PolicyEvaluation) []PolicyEvaluation { e[0].ScopeKey = "contract:acc://c"; return e },
		"type":      func(e []PolicyEvaluation) []PolicyEvaluation { e[0].PolicyType = "escrow:refund"; return e },
		"order":     func(e []PolicyEvaluation) []PolicyEvaluation { e[0], e[1] = e[1], e[0]; return e },
		"dropped":   func(e []PolicyEvaluation) []PolicyEvaluation { return e[:1] },
		"content":   func(e []PolicyEvaluation) []PolicyEvaluation { return e },
	} {
		c := content
		if name == "content" {
			c[0] ^= 1
		}
		if BindPlanHash(c, mut(base())) == want {
			t.Errorf("changing the %s left the plan hash the approvals signed unchanged", name)
		}
	}
}

// TestThePlanHashBindsTheIntentFacts (infrix-core L3328): a subject that carries the intent's facts (its goal type, asset count and
// constraint count) binds each of them; a subject that carries none binds exactly what it bound before they were carried (the shared vector
// s28dkNoFactsPlanHash, computed by the binding at b5ba870), so no bundle sealed before them changes.
func TestThePlanHashBindsTheIntentFacts(t *testing.T) {
	content := [32]byte{1, 2, 3}
	amt := 10.0
	evals := func() []PolicyEvaluation {
		a := amt
		return []PolicyEvaluation{
			{PolicyType: "escrow:release", ScopeKey: "global", Policy: PolicyRef{Hash: [32]byte{9}}, Subject: PolicySubject{Actor: "acc://a", Contract: "acc://c", Function: "release", BlockHeight: 7, Amount: &a}},
			{PolicyType: "system:authorization", ScopeKey: "global", Policy: PolicyRef{Hash: [32]byte{8}}, Subject: PolicySubject{Actor: "acc://a", BlockHeight: 7}},
		}
	}
	if got := hex.EncodeToString(func() []byte { h := BindPlanHash(content, evals()); return h[:] }()); got != s28dkNoFactsPlanHash {
		t.Fatalf("a plan governed under subjects that carry no intent facts binds %s; want the pre-L3328 binding %s", got, s28dkNoFactsPlanHash)
	}
	u := func(v uint64) *uint64 { return &v }
	withFacts := func() []PolicyEvaluation {
		e := evals()
		e[0].Subject.GoalType, e[0].Subject.AssetCount, e[0].Subject.ConstraintCount = "CONTRACT_CALL", u(2), u(3)
		return e
	}
	want := BindPlanHash(content, withFacts())
	if hex.EncodeToString(want[:]) == s28dkNoFactsPlanHash {
		t.Fatal("carrying the intent facts left the plan hash unchanged")
	}
	if got := hex.EncodeToString(want[:]); got != s28dkFactsPlanHash {
		t.Fatalf("a plan governed under subjects that carry the intent facts binds %s; want the shared vector %s", got, s28dkFactsPlanHash)
	}
	for name, mut := range map[string]func(e []PolicyEvaluation) []PolicyEvaluation{
		"goal type":           func(e []PolicyEvaluation) []PolicyEvaluation { e[0].Subject.GoalType = "CONTRACT_DEPLOY"; return e },
		"asset count":         func(e []PolicyEvaluation) []PolicyEvaluation { e[0].Subject.AssetCount = u(1); return e },
		"constraint count":    func(e []PolicyEvaluation) []PolicyEvaluation { e[0].Subject.ConstraintCount = u(0); return e },
		"no asset count":      func(e []PolicyEvaluation) []PolicyEvaluation { e[0].Subject.AssetCount = nil; return e },
		"no constraint count": func(e []PolicyEvaluation) []PolicyEvaluation { e[0].Subject.ConstraintCount = nil; return e },
		"facts moved": func(e []PolicyEvaluation) []PolicyEvaluation {
			e[1].Subject = e[0].Subject
			e[0].Subject.GoalType = ""
			return e
		},
	} {
		if BindPlanHash(content, mut(withFacts())) == want {
			t.Errorf("changing the %s left the plan hash the approvals signed unchanged", name)
		}
	}
}
