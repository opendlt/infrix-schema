// Copyright 2026 The Infrix Authors
//
// Use of this source code is governed by an MIT-style
// license that can be found in the LICENSE file or at
// https://opensource.org/licenses/MIT.

package policyeval

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func compTestDoc(t *testing.T, id, typ, condition string) json.RawMessage {
	t.Helper()
	d := &PolicyDocument{ID: id, Name: id, Type: typ, DefaultEffect: EffectDeny, Rules: []DocumentRule{
		{ID: id + ":allow", Priority: 100, Condition: condition, Effect: EffectAllow, AuditMsg: id + " allowed", Enabled: true},
	}}
	c, err := EncodeDocument(d)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func compTestEncode(t *testing.T, c *CompositionDocument) []byte {
	t.Helper()
	content, err := EncodeComposition(c)
	if err != nil {
		t.Fatalf("encode %s: %v", c.ID, err)
	}
	return content
}

func compTestDecide(t *testing.T, content []byte, actor string) Outcome {
	t.Helper()
	e, err := DecodeEvaluable(content)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	out, err := e.Decide(&SubjectOnlyContext{Subject: Subject{Actor: actor, Contract: "acc://c.acme/x"}})
	if err != nil {
		t.Fatalf("decide: %v", err)
	}
	return out
}

// infrix-core L3042 (b), 2c-28dr: a composed decision (and/or) re-runs from its content: every member, then Combine, the node's own body.
func TestCompositionAndOrReRunTheirMembers(t *testing.T) {
	identified := compTestDoc(t, "system:object:create", "object:create", `actor::identity() != ""`)
	alice := compTestDoc(t, "system:object:transition", "object:transition", `actor::identity() == "acc://alice.acme"`)
	and := compTestEncode(t, &CompositionDocument{ID: "composed:object:lifecycle", Type: "object:lifecycle", Mode: CompositionAND,
		Members: []json.RawMessage{identified, alice}})
	if out := compTestDecide(t, and, "acc://alice.acme"); !out.Allowed() || out.MatchedRule != "" {
		t.Fatalf("AND of two allowing members = %+v, want an allow with no matched rule", out)
	}
	if out := compTestDecide(t, and, "acc://bob.acme"); out.Allowed() || out.MatchedRule != "" {
		t.Fatalf("AND whose second member denies by default = %+v, want a deny with the member's (empty) rule", out)
	}
	or := compTestEncode(t, &CompositionDocument{ID: "composed:or", Type: "object:lifecycle", Mode: CompositionOR,
		Members: []json.RawMessage{alice, identified}})
	if out := compTestDecide(t, or, "acc://bob.acme"); !out.Allowed() || out.MatchedRule != "system:object:create:allow" {
		t.Fatalf("OR allowed by its second member = %+v, want that member's rule", out)
	}
	if out := compTestDecide(t, or, ""); out.Allowed() {
		t.Fatalf("OR of two denying members = %+v, want a deny", out)
	}
	// Combine's deciding index
	if _, i, err := Combine(CompositionAND, []Outcome{{Effect: EffectAllow}, {Effect: EffectDeny, MatchedRule: "r"}}); err != nil || i != 1 {
		t.Fatalf("AND decided by member %d (%v), want 1", i, err)
	}
	if _, _, err := Combine(CompositionAND, nil); err == nil {
		t.Fatal("an empty combination decides")
	}
	if _, _, err := Combine(CompositionOverride, []Outcome{{Effect: EffectAllow}}); err == nil {
		t.Fatal("Combine accepts the override mode, which only Precedence decides")
	}
}

// infrix-core L3042 (b), 2c-28dr: an override composition re-runs the decided member and, only when it denies, the override member: the
// registry's precedence, through Precedence.
func TestCompositionOverrideReRunsThePrecedence(t *testing.T) {
	governance := compTestDoc(t, "system:governance", "governance", `actor::identity() == "acc://alice.acme"`)
	override := compTestDoc(t, "system:emergency_override", "governance:emergency_override", `actor::identity() == "acc://admin.acme"`)
	c := compTestEncode(t, &CompositionDocument{ID: "override:governance", Type: "governance", Mode: CompositionOverride,
		Members: []json.RawMessage{governance, override}})
	if out := compTestDecide(t, c, "acc://alice.acme"); out.MatchedRule != "system:governance:allow" {
		t.Fatalf("an allowed decision is replaced by its override: %+v", out)
	}
	if out := compTestDecide(t, c, "acc://admin.acme"); !out.Allowed() || out.MatchedRule != "system:emergency_override:allow" {
		t.Fatalf("a denial the override admits = %+v, want the override's allow", out)
	}
	if out := compTestDecide(t, c, "acc://eve.acme"); out.Allowed() {
		t.Fatalf("a denial the override does not admit = %+v, want the denial", out)
	}
	// Precedence: an override that cannot be decided leaves the denial
	if out, over := Precedence(Outcome{Effect: EffectDeny, MatchedRule: "d"}, func() (Outcome, error) { return Outcome{}, errors.New("x") }); over || out.MatchedRule != "d" {
		t.Fatalf("an undecidable override replaced the denial: %+v %v", out, over)
	}
	// bites: an override with one member, and one whose decided member is another type
	if _, err := EncodeComposition(&CompositionDocument{ID: "o", Type: "governance", Mode: CompositionOverride, Members: []json.RawMessage{governance}}); err == nil {
		t.Fatal("an override of one member encodes")
	}
	if _, err := EncodeComposition(&CompositionDocument{ID: "o", Type: "authorization", Mode: CompositionOverride, Members: []json.RawMessage{governance, override}}); err == nil {
		t.Fatal("an override whose decided member is another type encodes")
	}
}

// The composition's content is canonical and addressed: one composition has one content; a tampered member changes the address; a document
// and a composition never read as each other; empty, unknown-mode and too-deep compositions are refused by name.
func TestCompositionContentIsCanonicalAndRefusesMalformedShapes(t *testing.T) {
	a := compTestDoc(t, "a", "object:create", `actor::identity() != ""`)
	b := compTestDoc(t, "b", "object:transition", `actor::identity() != ""`)
	c := compTestEncode(t, &CompositionDocument{ID: "c", Type: "object:lifecycle", Mode: CompositionAND, Members: []json.RawMessage{a, b}})
	if _, err := DecodeDocument(c); err == nil {
		t.Fatal("a composition decodes as a policy document")
	}
	if _, err := DecodeComposition(a); err == nil {
		t.Fatal("a policy document decodes as a composition")
	}
	if e, err := DecodeEvaluable(a); err != nil || e.PolicyType() != "object:create" {
		t.Fatalf("DecodeEvaluable on a document: %v %v", e, err)
	}
	spaced := []byte(strings.Replace(string(c), `"mode":"and"`, `"mode": "and"`, 1))
	if _, err := DecodeComposition(spaced); !errors.Is(err, ErrDocumentNotCanonical) {
		t.Fatalf("a non-canonical composition: %v", err)
	}
	b2 := compTestDoc(t, "b", "object:transition", `actor::identity() == "x"`)
	c2 := compTestEncode(t, &CompositionDocument{ID: "c", Type: "object:lifecycle", Mode: CompositionAND, Members: []json.RawMessage{a, b2}})
	if ContentHash(c2) == ContentHash(c) {
		t.Fatal("a changed member does not change the composition's address")
	}
	for name, bad := range map[string]*CompositionDocument{
		"empty":        {ID: "e", Type: "t", Mode: CompositionAND, Members: []json.RawMessage{}},
		"unknown mode": {ID: "u", Type: "t", Mode: "xor", Members: []json.RawMessage{a}},
		"no id":        {Type: "t", Mode: CompositionAND, Members: []json.RawMessage{a}},
		"bad member":   {ID: "m", Type: "t", Mode: CompositionAND, Members: []json.RawMessage{json.RawMessage(`{"id":"x"}`)}},
	} {
		if _, err := EncodeComposition(bad); err == nil {
			t.Fatalf("a composition with %s encodes", name)
		}
	}
	nested := a
	for i := 0; i <= MaxCompositionDepth; i++ {
		nested = compTestEncodeRaw(&CompositionDocument{ID: "n", Type: "object:create", Mode: CompositionAND, Members: []json.RawMessage{nested}})
	}
	if _, err := DecodeEvaluable(nested); err == nil {
		t.Fatal("a composition nested past MaxCompositionDepth decodes")
	}
}

func compTestEncodeRaw(c *CompositionDocument) json.RawMessage {
	b, _ := json.Marshal(c)
	return b
}

// infrix-core L3042 (b): the no-policy default is an exact document: no rules, the registry's default effect, no matched rule.
func TestNoPolicyDocumentDecidesTheDefault(t *testing.T) {
	for _, eff := range []Effect{EffectDeny, EffectAllow} {
		content, err := EncodeDocument(NoPolicyDocument("intent:submit", eff))
		if err != nil {
			t.Fatal(err)
		}
		if out := compTestDecide(t, content, "acc://alice.acme"); out.Effect != eff || out.MatchedRule != "" {
			t.Fatalf("the no-policy default (%s) re-runs to %+v", eff, out)
		}
	}
}
