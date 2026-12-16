// Copyright 2026 The Infrix Authors
//
// Use of this source code is governed by an MIT-style
// license that can be found in the LICENSE file or at
// https://opensource.org/licenses/MIT.

package evidence

import (
	"crypto/sha256"
	"encoding/binary"
	"slices"
	"testing"
)

// A ROLE RECORD COMMITS TO ITS EMERGENCY BINDINGS (infrix-core L3042, 2c-28dv): a record with none hashes byte-identically to a v1 record (so
// every earlier proof recomputes); a record with some hashes under the v2 tag over the roles and every field of every binding (recomputed here
// outside the function); any field changed moves the hash; the record form is canonical and RecordHash refuses a leaf not in it.
func TestS28dvARoleRecordCommitsToItsEmergencyBindings(t *testing.T) {
	roles := CanonicalRoles([]string{"Signer"})
	if RoleRecordContentHash(roles, nil) != RoleRecordHash(roles) {
		t.Fatal("a record with no emergency binding does not hash as a v1 record")
	}
	em := CanonicalEmergencyBindings([]EmergencyBinding{
		{Role: " Emergency_Admin", State: "Active", IsEmergency: true, ReviewStatus: "Reviewed", ScopeType: "Domain", ScopeTarget: "acc://Vault.acme/"},
		{Role: "emergency_admin", State: "active", IsEmergency: true, ReviewStatus: "reviewed", ScopeType: "domain", ScopeTarget: "acc://vault.acme"},
		{Role: "", State: "active"},
	})
	want := []EmergencyBinding{{Role: "emergency_admin", State: "active", IsEmergency: true, ReviewStatus: "reviewed", ScopeType: "domain", ScopeTarget: "acc://vault.acme"}}
	if !slices.Equal(em, want) {
		t.Fatalf("record form %+v; want %+v", em, want)
	}
	h := sha256.New()
	var n [8]byte
	put := func(s string) {
		binary.BigEndian.PutUint64(n[:], uint64(len(s)))
		h.Write(n[:])
		h.Write([]byte(s))
	}
	h.Write([]byte("infrix:role-record:v2"))
	binary.BigEndian.PutUint64(n[:], 1)
	h.Write(n[:])
	put("signer")
	binary.BigEndian.PutUint64(n[:], 1)
	h.Write(n[:])
	put("emergency_admin")
	put("active")
	h.Write([]byte{1})
	put("reviewed")
	put("domain")
	put("acc://vault.acme")
	var wantHash [32]byte
	copy(wantHash[:], h.Sum(nil))
	got := RoleRecordContentHash(roles, em)
	if got != wantHash {
		t.Fatalf("v2 record hash %x; want %x", got, wantHash)
	}
	for name, mut := range map[string]func(*EmergencyBinding){
		"role": func(b *EmergencyBinding) { b.Role = "emergency_adm" }, "state": func(b *EmergencyBinding) { b.State = "suspended" },
		"emergency": func(b *EmergencyBinding) { b.IsEmergency = false }, "review": func(b *EmergencyBinding) { b.ReviewStatus = "pending_review" },
		"scope type": func(b *EmergencyBinding) { b.ScopeType = "contract" }, "scope target": func(b *EmergencyBinding) { b.ScopeTarget = "acc://other.acme" },
	} {
		b := em[0]
		mut(&b)
		if RoleRecordContentHash(roles, []EmergencyBinding{b}) == got {
			t.Fatalf("changing the binding's %s does not move the record hash", name)
		}
	}
	// a holder with emergency bindings and no global role has a leaf
	leaf := &RoleRecordLeaf{Holder: "acc://em.acme", Roles: []string{}, Emergency: em}
	if lh, err := leaf.RecordHash(); err != nil || lh != RoleRecordContentHash(nil, em) {
		t.Fatalf("an emergency-only leaf: %x %v", lh, err)
	}
	for name, l := range map[string]*RoleRecordLeaf{
		"empty":                 {Holder: "acc://em.acme"},
		"holder not canonical":  {Holder: "acc://Em.acme", Emergency: em},
		"roles not canonical":   {Holder: "acc://em.acme", Roles: []string{"b", "a"}},
		"binding not canonical": {Holder: "acc://em.acme", Emergency: []EmergencyBinding{{Role: "Emergency_Admin", State: "active"}}},
		"binding twice":         {Holder: "acc://em.acme", Emergency: []EmergencyBinding{want[0], want[0]}},
	} {
		if _, err := l.RecordHash(); err == nil {
			t.Fatalf("%s: RecordHash accepted %+v", name, l)
		}
	}
}
