// Copyright 2026 The Infrix Authors
//
// Use of this source code is governed by an MIT-style
// license that can be found in the LICENSE file or at
// https://opensource.org/licenses/MIT.

package evidence

import (
	"encoding/hex"
	"strings"
	"testing"
)

// loadMemberDigestsVector is the shared vector bundle sealed under rule 3.
func loadMemberDigestsVector(t *testing.T) *EvidenceBundle {
	t.Helper()
	b := loadBundleHashVector(t)
	b.BundleHash, b.BundleHashRule = [32]byte{}, BundleHashRuleLegacy
	if err := b.Finalize(); err != nil {
		t.Fatal(err)
	}
	if b.BundleHashRule != BundleHashRuleMemberDigests || hex.EncodeToString(b.BundleHash[:]) != bundleHashMemberDigestsVectorHex {
		t.Fatalf("premise: the vector sealed under rule %d hash %x, want rule 3 hash %s", b.BundleHashRule, b.BundleHash, bundleHashMemberDigestsVectorHex)
	}
	return b
}

// redactVector is the vector with its approval identity and its decision's scope replaced, as a disclosure tier serves it.
func redactVector(t *testing.T, b *EvidenceBundle) *EvidenceBundle {
	t.Helper()
	r := *b
	r.ApprovalEvidence = append([]ApprovalEvidenceRef(nil), b.ApprovalEvidence...)
	r.ApprovalEvidence[0].Identity = "id:0x0123456789abcdef"
	r.PolicyDecisions = append([]DecisionProofRef(nil), b.PolicyDecisions...)
	r.PolicyDecisions[0].ScopeKey = "scope:0x0123456789abcdef"
	if err := b.Redact(&r, "anonymous"); err != nil {
		t.Fatal(err)
	}
	return &r
}

// A RULE-3 BUNDLE REDACTED FOR A TIER RECOMPUTES TO ITS HASH (brief 2c-28dc): the manifest names exactly the members the tier changed, each
// with the digest it was sealed with; the bundle recomputes from the members it keeps and the digests it carries.
func TestARedactedRule3BundleRecomputesToItsHash(t *testing.T) {
	b := loadMemberDigestsVector(t)
	r := redactVector(t, b)
	if r.Redaction == nil || r.Redaction.Tier != "anonymous" || len(r.Redaction.Withheld) != 2 ||
		r.Redaction.Withheld[0].Member != MemberPolicyDecisions || r.Redaction.Withheld[1].Member != MemberApprovalEvidence {
		t.Fatalf("the manifest must withhold exactly the two members the tier changed, in sealed order: %+v", r.Redaction)
	}
	for _, w := range r.Redaction.Withheld {
		want, _ := b.MemberDigest(w.Member)
		if w.Digest != want {
			t.Errorf("withheld %s carries digest %x, sealed with %x", w.Member, w.Digest, want)
		}
	}
	if tier, ok := r.Withholds(MemberApprovalEvidence); !ok || tier != "anonymous" {
		t.Fatal("Withholds must name the withheld member and its tier")
	}
	if _, ok := r.Withholds(MemberStepOutcomes); ok {
		t.Fatal("a member the tier left unchanged must not be withheld")
	}
	got, err := r.ComputeBundleHash()
	if err != nil || got != b.BundleHash {
		t.Fatalf("the redacted bundle recomputes to %x (%v), sealed %x", got, err, b.BundleHash)
	}
	// the same redaction without its manifest is a changed bundle
	bare := *r
	bare.Redaction = nil
	if got, _ := bare.ComputeBundleHash(); got == b.BundleHash {
		t.Fatal("a redacted bundle without its manifest recomputed to the sealed hash")
	}
}

// What a manifest cannot do: an altered withheld digest, a kept member altered, a sealed member withheld without its digest, a member
// named twice or one no tier may withhold.
func TestARedactionManifestIsReadNeverTrusted(t *testing.T) {
	b := loadMemberDigestsVector(t)
	altered := redactVector(t, b)
	altered.Redaction.Withheld[1].Digest[0] ^= 1
	if got, err := altered.ComputeBundleHash(); err != nil || got == b.BundleHash {
		t.Fatalf("a withheld digest altered must recompute to another hash (got %x, %v)", got, err)
	}
	kept := redactVector(t, b)
	kept.StepOutcomes = append([]StepOutcomeRef(nil), b.StepOutcomes...)
	kept.StepOutcomes[0].ActualGas++
	if got, _ := kept.ComputeBundleHash(); got == b.BundleHash {
		t.Fatal("a kept member altered must recompute to another hash")
	}
	refuse := map[string]func(m *RedactionManifest){
		"no digest": func(m *RedactionManifest) { m.Withheld[0].Digest = [32]byte{} },
		"twice":     func(m *RedactionManifest) { m.Withheld = append(m.Withheld, m.Withheld[0]) },
		"unknown":   func(m *RedactionManifest) { m.Withheld[0].Member = "planContentHash" },
	}
	for name, mutate := range refuse {
		r := redactVector(t, b)
		mutate(r.Redaction)
		if _, err := r.ComputeBundleHash(); err == nil {
			t.Errorf("%s: the manifest was not refused", name)
		}
	}
	// a proof member is withheld without a digest, and recomputes
	proof := *b
	proof.StorageProofs = []StorageInclusionProof{{Contract: "acc://c.acme", Key: "k", Value: []byte("v")}}
	red := proof
	red.StorageProofs = []StorageInclusionProof{{Contract: "scope:0x01", Key: "k"}}
	if err := proof.Redact(&red, "operational"); err != nil {
		t.Fatal(err)
	}
	if _, ok := red.Withholds(MemberStorageProofs); !ok || red.Redaction.Withheld[0].Digest != ([32]byte{}) {
		t.Fatalf("a storage proof redacted must be withheld without a digest: %+v", red.Redaction)
	}
	if got, err := red.ComputeBundleHash(); err != nil || got != b.BundleHash {
		t.Fatalf("a withheld proof member must not move the hash: %x %v", got, err)
	}
}

// A bundle sealed under rule 2 seals no member digests: redacted, its withheld members carry none, and it does not recompute (the verifier
// reports its seal as not checked). Rule 2's vector still recomputes exactly.
func TestARedactedRule2BundleCarriesNoDigests(t *testing.T) {
	b := loadBundleHashVector(t)
	r := redactVector(t, b)
	for _, w := range r.Redaction.Withheld {
		if w.Digest != ([32]byte{}) {
			t.Fatalf("a rule-2 bundle's withheld %s carries a digest it was never sealed with", w.Member)
		}
	}
	if got, _ := r.ComputeBundleHash(); got == b.BundleHash {
		t.Fatal("a redacted rule-2 bundle recomputed to its hash")
	}
	if got, _ := loadBundleHashVector(t).ComputeBundleHash(); hex.EncodeToString(got[:]) != bundleHashVectorHex {
		t.Fatal("rule 2's vector no longer recomputes")
	}
	if err := b.Redact(r, ""); err == nil || !strings.Contains(err.Error(), "tier") {
		t.Fatal("a redaction without a tier must be refused")
	}
}
