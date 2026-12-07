// Copyright 2026 The Infrix Authors
//
// Use of this source code is governed by an MIT-style
// license that can be found in the LICENSE file or at
// https://opensource.org/licenses/MIT.

package evidence

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"hash"
	"sort"
)

// A BUNDLE REDACTED FOR A DISCLOSURE TIER (brief 2c-28dc). A node serves a bundle to an unprivileged reader with members redacted (identities
// hashed, signature material and free text dropped). Under rules 0 and 2 the bundle hash covers each member's JSON, so a redacted bundle no
// longer recomputes to its hash and a verifier reports it as changed after it was sealed: a wrong claim about a bundle that was disclosed, not
// tampered. Under rule 3 each member is sealed through its own digest; a redacted bundle carries a manifest naming its tier and, for each
// member it withholds, the digest the member was sealed with. It recomputes to its hash from the members it keeps and the digests it carries,
// a withheld digest altered still reads as a changed bundle, and a verifier reports each withheld member as not checked.

// The members of a bundle a disclosure tier may withhold. The sealed members are written into a rule-3 BundleHash through their digests, in
// this order; the proof members are proven against roots the bundle carries, never sealed, so a withheld one carries no digest.
const (
	MemberPolicyDecisions   = "policyDecisions"
	MemberApprovalEvidence  = "approvalEvidence"
	MemberTrustAssumptions  = "trustAssumptions"
	MemberExternalProofs    = "externalProofs"
	MemberDriftAnalysis     = "driftAnalysis"
	MemberStepOutcomes      = "stepOutcomes"
	MemberPolicyEvaluations = "policyEvaluations"
	MemberStorageProofs     = "storageProofs"
)

// SealedMembers are the members a rule-3 BundleHash seals through their digests, in the order it writes them.
var SealedMembers = []string{
	MemberPolicyDecisions, MemberApprovalEvidence, MemberTrustAssumptions, MemberExternalProofs,
	MemberDriftAnalysis, MemberStepOutcomes, MemberPolicyEvaluations,
}

// ProofMembers are the members a tier may withhold that no BundleHash seals: each is proven against a root the bundle carries.
var ProofMembers = []string{MemberStorageProofs}

// MemberDigestTag domain-separates a member's digest.
const MemberDigestTag = "infrix:bundle-member:v3"

// RedactionManifest says which members of a bundle a disclosure tier withheld (EvidenceBundle.Redaction).
type RedactionManifest struct {
	// Tier is the disclosure tier the bundle was redacted for (the reader's purpose, or "anonymous").
	Tier string `json:"tier"`
	// Withheld are the members the tier withheld, in SealedMembers then ProofMembers order.
	Withheld []WithheldMember `json:"withheld"`
}

// WithheldMember is one member a tier withheld: the bundle still carries the member in its redacted form, which is not the content sealed.
type WithheldMember struct {
	Member string `json:"member"`
	// Digest is the member's digest as sealed (MemberDigest of the unredacted bundle); zero for a proof member, which is not sealed.
	Digest [32]byte `json:"digest,omitempty"`
}

// memberJSON is the canonical encoding of a member: its JSON, or nil when the member is absent (an empty list and a nil one are the same member).
func (b *EvidenceBundle) memberJSON(member string) ([]byte, error) {
	var v any
	switch member {
	case MemberPolicyDecisions:
		if len(b.PolicyDecisions) > 0 {
			v = b.PolicyDecisions
		}
	case MemberApprovalEvidence:
		if len(b.ApprovalEvidence) > 0 {
			v = b.ApprovalEvidence
		}
	case MemberTrustAssumptions:
		if len(b.TrustAssumptions) > 0 {
			v = b.TrustAssumptions
		}
	case MemberExternalProofs:
		if len(b.ExternalProofs) > 0 {
			v = b.ExternalProofs
		}
	case MemberDriftAnalysis:
		if b.DriftAnalysis != nil {
			v = b.DriftAnalysis
		}
	case MemberStepOutcomes:
		if len(b.StepOutcomes) > 0 {
			v = b.StepOutcomes
		}
	case MemberPolicyEvaluations:
		if len(b.PolicyEvaluations) > 0 {
			v = b.PolicyEvaluations
		}
	case MemberStorageProofs:
		if len(b.StorageProofs) > 0 {
			v = b.StorageProofs
		}
	default:
		return nil, fmt.Errorf("evidence: %q is not a member of a bundle a tier may withhold", member)
	}
	if v == nil {
		return nil, nil
	}
	data, err := json.Marshal(v)
	if err != nil {
		return nil, fmt.Errorf("evidence: marshal member %s of bundle intent=%s plan=%s: %w", member, b.IntentID, b.PlanID, err)
	}
	return data, nil
}

// MemberDigest is the digest a rule-3 BundleHash seals a member through: SHA-256 of the tag, the member's name and its canonical JSON, each
// length-prefixed, an absent member included (its JSON empty).
func (b *EvidenceBundle) MemberDigest(member string) ([32]byte, error) {
	data, err := b.memberJSON(member)
	if err != nil {
		return [32]byte{}, err
	}
	h := sha256.New()
	for _, part := range [][]byte{[]byte(MemberDigestTag), []byte(member), data} {
		var n [8]byte
		binary.BigEndian.PutUint64(n[:], uint64(len(part)))
		h.Write(n[:])
		h.Write(part)
	}
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out, nil
}

// Withholds reports whether the bundle's redaction manifest withholds member, and the tier it was withheld for.
func (b *EvidenceBundle) Withholds(member string) (tier string, withheld bool) {
	if b.Redaction == nil {
		return "", false
	}
	for _, w := range b.Redaction.Withheld {
		if w.Member == member {
			return b.Redaction.Tier, true
		}
	}
	return "", false
}

// writeMemberDigests writes the sealed members of a rule-3 bundle: each under its own tag, through the digest the manifest carries for a
// withheld member, else through the digest of the member the bundle carries. A withheld sealed member carrying no digest, a member named
// twice, or a member no tier may withhold is refused: the manifest is read, never trusted to be well formed.
func (b *EvidenceBundle) writeMemberDigests(h hash.Hash) error {
	carried := map[string][32]byte{}
	if b.Redaction != nil {
		known := map[string]bool{}
		for _, m := range SealedMembers {
			known[m] = true
		}
		for _, m := range ProofMembers {
			known[m] = false
		}
		for _, w := range b.Redaction.Withheld {
			sealed, ok := known[w.Member]
			if !ok {
				return fmt.Errorf("ComputeBundleHash: bundle intent=%s plan=%s withholds %q, which is not a member a tier may withhold", b.IntentID, b.PlanID, w.Member)
			}
			if _, dup := carried[w.Member]; dup {
				return fmt.Errorf("ComputeBundleHash: bundle intent=%s plan=%s withholds %q twice", b.IntentID, b.PlanID, w.Member)
			}
			if sealed && w.Digest == ([32]byte{}) {
				return fmt.Errorf("ComputeBundleHash: bundle intent=%s plan=%s withholds the sealed member %q without the digest it was sealed with", b.IntentID, b.PlanID, w.Member)
			}
			carried[w.Member] = w.Digest
		}
	}
	for _, m := range SealedMembers {
		d, ok := carried[m]
		if !ok {
			var err error
			if d, err = b.MemberDigest(m); err != nil {
				return fmt.Errorf("ComputeBundleHash: %w", err)
			}
		}
		h.Write([]byte("member:" + m))
		h.Write(d[:])
	}
	return nil
}

// Redact stamps redacted, a copy of b with members redacted for tier, with the manifest of what it withholds: every sealed or proof member
// whose redacted form differs from b's, each sealed one with the digest b sealed it with. A member the tier left unchanged is not withheld
// and stays checkable. A bundle sealed under rule 0 or 2 seals no member digests, so its withheld sealed members carry none and it cannot
// recompute to its hash: a verifier reports its seal as not checked, never as changed.
func (b *EvidenceBundle) Redact(redacted *EvidenceBundle, tier string) error {
	if redacted == nil {
		return fmt.Errorf("evidence: redact: no redacted bundle")
	}
	if tier == "" {
		return fmt.Errorf("evidence: redact: the disclosure tier is required")
	}
	m := &RedactionManifest{Tier: tier}
	members := append(append([]string(nil), SealedMembers...), ProofMembers...)
	sealedSet := map[string]bool{}
	for _, s := range SealedMembers {
		sealedSet[s] = true
	}
	for _, member := range members {
		orig, err := b.memberJSON(member)
		if err != nil {
			return err
		}
		red, err := redacted.memberJSON(member)
		if err != nil {
			return err
		}
		if bytes.Equal(orig, red) {
			continue
		}
		w := WithheldMember{Member: member}
		if sealedSet[member] && b.BundleHashRule == BundleHashRuleMemberDigests {
			if w.Digest, err = b.MemberDigest(member); err != nil {
				return err
			}
		}
		m.Withheld = append(m.Withheld, w)
	}
	sort.SliceStable(m.Withheld, func(i, j int) bool { return memberOrder(m.Withheld[i].Member) < memberOrder(m.Withheld[j].Member) })
	if len(m.Withheld) == 0 {
		redacted.Redaction = nil
		return nil
	}
	redacted.Redaction = m
	return nil
}

func memberOrder(member string) int {
	for i, m := range SealedMembers {
		if m == member {
			return i
		}
	}
	for i, m := range ProofMembers {
		if m == member {
			return len(SealedMembers) + i
		}
	}
	return len(SealedMembers) + len(ProofMembers)
}
