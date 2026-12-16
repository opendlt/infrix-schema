// Copyright 2026 The Infrix Authors
//
// Use of this source code is governed by an MIT-style
// license that can be found in the LICENSE file or at
// https://opensource.org/licenses/MIT.

package evidence

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"slices"
	"sort"
	"strings"
)

// THE ROLE REGISTRY UNDER THE NODE STATE ROOT (infrix-core L3112, brief 28bu row 2 (a); 28co).
//
// A policy that reads actor::role is decided over the node's role registry, which the contract state proofs (StorageInclusionProof,
// AccountInclusionProof) never covered. The node commits the registry as one more leaf of its sealed node state tree: the leaf of the account
// RoleRegistryAccount, whose root is a sealed tree (the node state tree's own hashing: leaves sorted by holder, positional, an odd last node
// carried up, sealed with its leaf count) over one leaf per holder that holds at least one role in the global scope:
//
//	role leaf(holder, roles) = node-tree leaf(holder, RoleRecordHash(roles))
//	RoleRecordHash(roles)    = H("infrix:role-record:v1" || be64(n) || for each role in order: be64(len role) || role)
//
// Holder is the canonical identity (lower case, no trailing slash); roles are lower case, sorted, each once. A holder with no leaf holds no
// role globally. A holder that also holds emergency bindings in force (infrix-core L3042, 2c-28dv) has a leaf even with no global role, and
// its leaf commits to the bindings as well (RoleRecordContentHash, the v2 record); a leaf with none hashes as the v1 record above. A RoleRecordProof proves either the holder's leaf (Held) or that no leaf names it: the two adjacent leaves around it (Before,
// After: positional proofs at consecutive indexes of the same tree), or the one at an end of the tree, or the empty tree (Leaves 0). A verifier
// recomputes all of it against the bundle's StateRoot; nothing here is credited because the node wrote it.

// RoleRegistryAccount is the account whose leaf in the sealed node state tree is the role registry's root.
const RoleRegistryAccount = "infrix:system/role-registry"

// RoleRecordTag domain-separates a role record's hash.
const RoleRecordTag = "infrix:role-record:v1"

// RoleRegistryProof proves what roles holders held in the global scope at the bundle's StateRoot.
type RoleRegistryProof struct {
	// RegistryRoot is the role registry's sealed root; Account proves it is RoleRegistryAccount's leaf in StateRoot.
	RegistryRoot [32]byte              `json:"registryRoot"`
	Account      AccountInclusionProof `json:"account"`
	// Leaves is the registry tree's leaf count, which every record's positional proof is against.
	Leaves  uint64            `json:"leaves"`
	Records []RoleRecordProof `json:"records"`
}

// RoleRecordProof proves the global roles of one holder: its leaf (Held), or no leaf for it (Before and/or After, or an empty registry).
type RoleRecordProof struct {
	Holder string          `json:"holder"`
	Held   *RoleRecordLeaf `json:"held,omitempty"`
	Before *RoleRecordLeaf `json:"before,omitempty"`
	After  *RoleRecordLeaf `json:"after,omitempty"`
}

// RoleRecordLeaf is one leaf of the registry tree with its positional path. Emergency is the holder's emergency bindings in force at the
// registry's clock (infrix-core L3042, 2c-28dv), in record form (CanonicalEmergencyBindings); a leaf that carries none hashes exactly as
// before they were carried (RoleRecordContentHash).
type RoleRecordLeaf struct {
	Holder    string             `json:"holder"`
	Roles     []string           `json:"roles"`
	Emergency []EmergencyBinding `json:"emergency,omitempty"`
	Index     uint64             `json:"index"`
	Siblings  [][32]byte         `json:"siblings"`
}

// EmergencyBinding is one emergency role binding a registry leaf commits to: the role, the binding's lifecycle state, whether it is an
// emergency binding, its emergency review status and its scope (type and target). The override rule (policyeval actor::emergency_admin)
// decides over these fields, so a verifier answers it from what the leaf proves: which of them admit is decided by policyeval's one
// predicate, never by what the node filtered.
type EmergencyBinding struct {
	Role         string `json:"role"`
	State        string `json:"state"`
	IsEmergency  bool   `json:"isEmergency"`
	ReviewStatus string `json:"reviewStatus"`
	ScopeType    string `json:"scopeType"`
	ScopeTarget  string `json:"scopeTarget"`
}

// RoleRecordEmergencyTag domain-separates the hash of a role record that carries emergency bindings.
const RoleRecordEmergencyTag = "infrix:role-record:v2"

// CanonicalEmergencyBindings is a holder's emergency bindings in record form: the role, state, review status and scope type lower case and
// trimmed, the scope target lower case with surrounding space and trailing slashes removed, sorted by (role, scope type, scope target, state,
// review status, emergency), each record once; a binding with no role is dropped.
func CanonicalEmergencyBindings(bs []EmergencyBinding) []EmergencyBinding {
	out := make([]EmergencyBinding, 0, len(bs))
	for _, b := range bs {
		c := EmergencyBinding{
			Role: strings.ToLower(strings.TrimSpace(b.Role)), State: strings.ToLower(strings.TrimSpace(b.State)), IsEmergency: b.IsEmergency,
			ReviewStatus: strings.ToLower(strings.TrimSpace(b.ReviewStatus)), ScopeType: strings.ToLower(strings.TrimSpace(b.ScopeType)),
			ScopeTarget: CanonicalRoleHolder(b.ScopeTarget),
		}
		if c.Role == "" {
			continue
		}
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return emergencyLess(out[i], out[j]) })
	return slices.Compact(out)
}

func emergencyLess(a, b EmergencyBinding) bool {
	for _, p := range [][2]string{{a.Role, b.Role}, {a.ScopeType, b.ScopeType}, {a.ScopeTarget, b.ScopeTarget}, {a.State, b.State}, {a.ReviewStatus, b.ReviewStatus}} {
		if p[0] != p[1] {
			return p[0] < p[1]
		}
	}
	return !a.IsEmergency && b.IsEmergency
}

// RoleRecordContentHash is the hash a holder's leaf commits to: RoleRecordHash(roles) when the holder carries no emergency binding (byte-identical
// to every record before bindings were carried), and otherwise
//
//	H("infrix:role-record:v2" || be64(n) || for each role: be64(len) || role || be64(m) || for each binding:
//	  be64(len) || role || be64(len) || state || emergency(1 byte) || be64(len) || review || be64(len) || scope type || be64(len) || scope target)
//
// over the roles and bindings in record form.
func RoleRecordContentHash(roles []string, emergency []EmergencyBinding) [32]byte {
	if len(emergency) == 0 {
		return RoleRecordHash(roles)
	}
	h := sha256.New()
	var n [8]byte
	put := func(s string) {
		binary.BigEndian.PutUint64(n[:], uint64(len(s)))
		h.Write(n[:])
		h.Write([]byte(s))
	}
	h.Write([]byte(RoleRecordEmergencyTag))
	binary.BigEndian.PutUint64(n[:], uint64(len(roles)))
	h.Write(n[:])
	for _, r := range roles {
		put(r)
	}
	binary.BigEndian.PutUint64(n[:], uint64(len(emergency)))
	h.Write(n[:])
	for _, b := range emergency {
		put(b.Role)
		put(b.State)
		if b.IsEmergency {
			h.Write([]byte{1})
		} else {
			h.Write([]byte{0})
		}
		put(b.ReviewStatus)
		put(b.ScopeType)
		put(b.ScopeTarget)
	}
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

// RecordHash checks a leaf is in record form and returns the hash it commits to (RoleRecordContentHash): the holder canonical, the roles
// and the emergency bindings each in record form, and at least one of them (a holder with neither has no leaf). A verifier recomputes the
// leaf's inclusion from this hash; a leaf not in record form is refused, never re-canonicalised, because two forms of one record would
// prove one leaf twice.
func (l *RoleRecordLeaf) RecordHash() ([32]byte, error) {
	if l == nil {
		return [32]byte{}, fmt.Errorf("no registry leaf")
	}
	if l.Holder == "" || l.Holder != CanonicalRoleHolder(l.Holder) {
		return [32]byte{}, fmt.Errorf("a registry leaf names the holder %q, not in canonical form", l.Holder)
	}
	if len(l.Roles) == 0 && len(l.Emergency) == 0 {
		return [32]byte{}, fmt.Errorf("the registry leaf of %s carries no role and no emergency binding", l.Holder)
	}
	if !slices.Equal(l.Roles, CanonicalRoles(l.Roles)) {
		return [32]byte{}, fmt.Errorf("the registry leaf of %s carries the roles %q, not in record form", l.Holder, l.Roles)
	}
	if !slices.Equal(l.Emergency, CanonicalEmergencyBindings(l.Emergency)) {
		return [32]byte{}, fmt.Errorf("the registry leaf of %s carries emergency bindings not in record form", l.Holder)
	}
	return RoleRecordContentHash(l.Roles, l.Emergency), nil
}

// CanonicalRoleHolder is the holder form the registry tree is keyed by: lower case, surrounding space and trailing slashes removed.
func CanonicalRoleHolder(holder string) string {
	return strings.TrimRight(strings.ToLower(strings.TrimSpace(holder)), "/")
}

// CanonicalRoles is a role set in record form: lower case, sorted, each once, empty names dropped.
func CanonicalRoles(roles []string) []string {
	seen := make(map[string]bool, len(roles))
	out := make([]string, 0, len(roles))
	for _, r := range roles {
		r = strings.ToLower(strings.TrimSpace(r))
		if r == "" || seen[r] {
			continue
		}
		seen[r] = true
		out = append(out, r)
	}
	sort.Strings(out)
	return out
}

// RoleRecordHash is the hash of a holder's role set (in record form) that the holder's leaf commits to.
func RoleRecordHash(roles []string) [32]byte {
	h := sha256.New()
	var n [8]byte
	h.Write([]byte(RoleRecordTag))
	binary.BigEndian.PutUint64(n[:], uint64(len(roles)))
	h.Write(n[:])
	for _, r := range roles {
		binary.BigEndian.PutUint64(n[:], uint64(len(r)))
		h.Write(n[:])
		h.Write([]byte(r))
	}
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}
