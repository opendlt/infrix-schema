// Copyright 2026 The Infrix Authors
//
// Use of this source code is governed by an MIT-style
// license that can be found in the LICENSE file or at
// https://opensource.org/licenses/MIT.

package policyeval

import (
	"errors"
	"testing"
)

// s28dvOverrideCondition is the seeded emergency override rule in content form (infrix-core policybaseline, L3042, 2c-28dv).
const s28dvOverrideCondition = `actor::identity() != "" AND actor::emergency_admin() == 1`

// THE EMERGENCY OVERRIDE IS RE-DECIDED FROM WHAT THE BUNDLE PROVES (infrix-core L3042, 2c-28dv): actor::emergency_admin() parses, compiles
// and answers through the one predicate (EmergencyAdminCovers) over the proven actor's emergency bindings: a REVIEWED, active emergency_admin
// emergency binding whose scope covers scope::contract admits; an unreviewed one, a suspended one, a non-emergency one, another role, another
// account (a sibling sharing a prefix included) or an act with no account does not; an actor no proof covers is refused by name, never
// answered 0; an argument is refused.
func TestS28dvActorEmergencyAdminIsReDecidedFromTheProvenBindings(t *testing.T) {
	if src, ok := ResolveOperandSource("actor", "emergency_admin"); !ok || src != OpActorEmergencyAdmin || OperandSourceName(src) != "actor::emergency_admin" {
		t.Fatalf("actor::emergency_admin resolves to %v (%v), named %q", src, ok, OperandSourceName(src))
	}
	if !IsAuthorizationOperand(OpActorEmergencyAdmin) {
		t.Fatal("actor::emergency_admin is not an authorization operand")
	}
	doc := &PolicyDocument{ID: "system:emergency_override", Name: "Emergency Role Override", Type: "governance:emergency_override", Version: 1,
		DefaultEffect: EffectDeny, Rules: []DocumentRule{{ID: "system:emergency:allow-emergency-admin", Priority: 1000,
			Condition: s28dvOverrideCondition, Effect: EffectAllow, AuditMsg: "emergency admin override active", Enabled: true}}}
	content, err := EncodeDocument(doc)
	if err != nil {
		t.Fatal(err)
	}
	if doc, err = DecodeDocument(content); err != nil {
		t.Fatal(err)
	}
	reviewed := EmergencyBinding{Role: "emergency_admin", State: "active", IsEmergency: true, ReviewStatus: "reviewed", ScopeType: "domain", ScopeTarget: "acc://vault.acme"}
	decide := func(contract string, proven bool, bs ...EmergencyBinding) (Outcome, error) {
		return doc.Decide(&ProvenRolesContext{Subject: Subject{Actor: "acc://em.acme", Contract: contract}, ActorProven: proven, ActorEmergency: bs})
	}
	if out, err := decide("acc://vault.acme/escrow", true, reviewed); err != nil || !out.Allowed() || out.MatchedRule != "system:emergency:allow-emergency-admin" {
		t.Fatalf("a reviewed emergency admin inside its scope: %+v %v; want the override rule", out, err)
	}
	if out, err := decide("acc://Vault.acme", true, reviewed); err != nil || !out.Allowed() {
		t.Fatalf("a reviewed emergency admin at its scope target: %+v %v; want allowed", out, err)
	}
	for name, c := range map[string]struct {
		contract string
		b        EmergencyBinding
	}{
		"pending review":   {"acc://vault.acme/escrow", EmergencyBinding{Role: "emergency_admin", State: "active", IsEmergency: true, ReviewStatus: "pending_review", ScopeTarget: "acc://vault.acme"}},
		"suspended":        {"acc://vault.acme/escrow", EmergencyBinding{Role: "emergency_admin", State: "suspended", IsEmergency: true, ReviewStatus: "reviewed", ScopeTarget: "acc://vault.acme"}},
		"not an emergency": {"acc://vault.acme/escrow", EmergencyBinding{Role: "emergency_admin", State: "active", ReviewStatus: "reviewed", ScopeTarget: "acc://vault.acme"}},
		"another role":     {"acc://vault.acme/escrow", EmergencyBinding{Role: "admin", State: "active", IsEmergency: true, ReviewStatus: "reviewed", ScopeTarget: "acc://vault.acme"}},
		"another account":  {"acc://other.acme/escrow", reviewed},
		"a prefix sibling": {"acc://vault.acme2/escrow", reviewed},
		"no account":       {"", reviewed},
		"no scope target":  {"acc://vault.acme/escrow", EmergencyBinding{Role: "emergency_admin", State: "active", IsEmergency: true, ReviewStatus: "reviewed"}},
	} {
		if out, err := decide(c.contract, true, c.b); err != nil || out.Allowed() || out.MatchedRule != "" {
			t.Fatalf("%s: %+v %v; want the default deny", name, out, err)
		}
	}
	if out, err := decide("acc://vault.acme/escrow", true); err != nil || out.Allowed() {
		t.Fatalf("an actor proven to hold no emergency binding: %+v %v; want the default deny", out, err)
	}
	if _, err := decide("acc://vault.acme/escrow", false, reviewed); !errors.Is(err, ErrEmergencyNotProven) {
		t.Fatalf("an unproven actor: %v; want ErrEmergencyNotProven", err)
	}
	if _, err := (&SubjectOnlyContext{Subject: Subject{Actor: "acc://em.acme", Contract: "acc://vault.acme"}}).ResolveOperand(OpActorEmergencyAdmin, nil); err == nil {
		t.Fatal("the subject-only context answered actor::emergency_admin")
	}
	if _, err := ResolveActorEmergencyAdmin([]EmergencyBinding{reviewed}, "acc://vault.acme", []string{"acc://other.acme"}); err == nil {
		t.Fatal("actor::emergency_admin took an argument")
	}
}
