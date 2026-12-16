// Copyright 2026 The Infrix Authors
//
// Use of this source code is governed by an MIT-style
// license that can be found in the LICENSE file or at
// https://opensource.org/licenses/MIT.

package policyeval

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

// THE COMBINATIONS A NODE DECIDES WITH, IN CONTENT FORM (infrix-core L3042 (b), 2c-28dr).
//
// A decision that is not one set's evaluation had no content form, so no bundle exported it re-evaluable and no verifier credited it: a
// composed set's decision (the node's object:lifecycle, object:create AND object:transition), and an emergency override admitted past a
// governance denial (the registry consults the override set only after the decided set denied). A CompositionDocument is that decision's
// content: its members' own contents, in order, and the rule that combines them (Combine for and/or, Precedence for an override). The
// verifier decodes it with DecodeEvaluable and re-runs every member and the combination with the node's own bodies: the node composes and
// applies precedence through Combine and Precedence, so the two cannot drift.

// CompositionMode is how a composition combines its members' outcomes.
type CompositionMode string

const (
	// CompositionAND: every member must allow; the first member that does not decides the denial.
	CompositionAND CompositionMode = "and"
	// CompositionOR: one member allowing is enough; the first that allows decides; all must deny for a denial.
	CompositionOR CompositionMode = "or"
	// CompositionOverride: two members, the decided set and its override set. The decided set's outcome stands unless it denies and the
	// override set allows (the registry's emergency-override precedence).
	CompositionOverride CompositionMode = "override"
)

// The bounds a composition must keep.
const (
	MaxCompositionMembers = 16
	MaxCompositionDepth   = 4
)

// CompositionDocument is the content-addressed form of a combined decision. Members are the members' canonical contents (a PolicyDocument's
// or a nested CompositionDocument's), in the order the node evaluated them; the document's address (ContentHash of its canonical content)
// commits to every member's content.
type CompositionDocument struct {
	ID      string            `json:"id"`
	Type    string            `json:"type"`
	Mode    CompositionMode   `json:"mode"`
	Members []json.RawMessage `json:"members"`
}

// Evaluable is a decoded policy content a verifier re-runs: a PolicyDocument or a CompositionDocument.
type Evaluable interface {
	// PolicyType is the type of the decision the content decides.
	PolicyType() string
	// Decide re-runs the decision over ctx.
	Decide(ctx EvalContext) (Outcome, error)
}

// PolicyType implements Evaluable.
func (d *PolicyDocument) PolicyType() string { return d.Type }

// PolicyType implements Evaluable.
func (c *CompositionDocument) PolicyType() string { return c.Type }

// Combine is the one body that combines member outcomes under and/or (the node's ComposedPolicySet evaluation runs it): AND denies with the
// first member that does not allow and allows when every member allows; OR allows with the first member that allows and denies when none
// does. It returns the index of the deciding member, -1 when the combination itself decided (AND all allow, OR all deny). No member, or any
// other mode, is an error: an empty combination decides nothing.
func Combine(mode CompositionMode, outcomes []Outcome) (Outcome, int, error) {
	if len(outcomes) == 0 {
		return Outcome{}, -1, errors.New("policyeval: a combination of no members decides nothing")
	}
	switch mode {
	case CompositionAND:
		for i, o := range outcomes {
			if !o.Allowed() {
				return Outcome{Effect: EffectDeny, MatchedRule: o.MatchedRule, AuditMsg: o.AuditMsg}, i, nil
			}
		}
		return Outcome{Effect: EffectAllow, AuditMsg: "AND composition: all sets allow"}, -1, nil
	case CompositionOR:
		for i, o := range outcomes {
			if o.Allowed() {
				return Outcome{Effect: EffectAllow, MatchedRule: o.MatchedRule, AuditMsg: o.AuditMsg}, i, nil
			}
		}
		return Outcome{Effect: EffectDeny, AuditMsg: "OR composition: all sets deny"}, -1, nil
	default:
		return Outcome{}, -1, fmt.Errorf("policyeval: composition mode %q is neither and nor or", mode)
	}
}

// Precedence is the one override-precedence body (the node's registry runs it for an emergency override): the decided outcome stands when it
// allows; when it denies, the override is asked, and its outcome replaces the denial only when it allows. An override that cannot be decided
// leaves the denial standing. overridden reports whether the override's outcome is the result.
func Precedence(decided Outcome, override func() (Outcome, error)) (result Outcome, overridden bool) {
	if decided.Allowed() || override == nil {
		return decided, false
	}
	ov, err := override()
	if err != nil || !ov.Allowed() {
		return decided, false
	}
	return ov, true
}

// EncodeComposition validates a composition (its members decode, within the bounds) and writes its canonical content.
func EncodeComposition(c *CompositionDocument) ([]byte, error) {
	if c == nil {
		return nil, errors.New("policyeval: nil composition document")
	}
	if _, err := validateComposition(c, 0); err != nil {
		return nil, err
	}
	content, err := json.Marshal(c)
	if err != nil {
		return nil, fmt.Errorf("policyeval: encode composition document: %w", err)
	}
	if len(content) > MaxDocumentBytes {
		return nil, ErrDocumentTooLarge
	}
	return content, nil
}

// DecodeComposition reads a composition's content under the same rules DecodeDocument keeps (size first, no unknown fields, no trailing
// data, canonical encoding only) and decodes every member.
func DecodeComposition(content []byte) (*CompositionDocument, error) {
	return decodeComposition(content, 0)
}

// DecodeEvaluable reads a policy content a bundle carries: a PolicyDocument, or a CompositionDocument. Exactly one of the two decodes any
// content (each refuses the other's fields), so one content has one reading.
func DecodeEvaluable(content []byte) (Evaluable, error) {
	return decodeEvaluable(content, 0)
}

func decodeEvaluable(content []byte, depth int) (Evaluable, error) {
	doc, docErr := DecodeDocument(content)
	if docErr == nil {
		return doc, nil
	}
	comp, compErr := decodeComposition(content, depth)
	if compErr == nil {
		return comp, nil
	}
	if errors.Is(docErr, ErrDocumentTooLarge) {
		return nil, docErr
	}
	return nil, fmt.Errorf("policyeval: the content is neither a policy document (%v) nor a composition (%v)", docErr, compErr)
}

func decodeComposition(content []byte, depth int) (*CompositionDocument, error) {
	if len(content) > MaxDocumentBytes {
		return nil, ErrDocumentTooLarge
	}
	dec := json.NewDecoder(bytes.NewReader(content))
	dec.DisallowUnknownFields()
	var c CompositionDocument
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("policyeval: decode composition document: %w", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("policyeval: composition document has trailing data")
	}
	if c.Members == nil {
		return nil, errors.New("policyeval: composition document members must be an array")
	}
	canonical, err := json.Marshal(&c)
	if err != nil || !bytes.Equal(canonical, content) {
		return nil, ErrDocumentNotCanonical
	}
	if _, err := validateComposition(&c, depth); err != nil {
		return nil, err
	}
	return &c, nil
}

// validateComposition checks a composition's shape and decodes its members.
func validateComposition(c *CompositionDocument, depth int) ([]Evaluable, error) {
	if depth >= MaxCompositionDepth {
		return nil, fmt.Errorf("policyeval: composition nests deeper than MaxCompositionDepth (%d)", MaxCompositionDepth)
	}
	if c.ID == "" {
		return nil, errors.New("policyeval: composition document has no id")
	}
	if c.Type == "" {
		return nil, fmt.Errorf("policyeval: composition document %s has no type", c.ID)
	}
	switch c.Mode {
	case CompositionAND, CompositionOR:
		if len(c.Members) == 0 {
			return nil, fmt.Errorf("policyeval: composition %s has no members", c.ID)
		}
	case CompositionOverride:
		if len(c.Members) != 2 {
			return nil, fmt.Errorf("policyeval: override composition %s has %d members, want the decided set and its override", c.ID, len(c.Members))
		}
	default:
		return nil, fmt.Errorf("policyeval: composition %s mode %q is neither and, or nor override", c.ID, c.Mode)
	}
	if len(c.Members) > MaxCompositionMembers {
		return nil, fmt.Errorf("policyeval: composition %s has %d members, more than MaxCompositionMembers (%d)", c.ID, len(c.Members), MaxCompositionMembers)
	}
	members := make([]Evaluable, 0, len(c.Members))
	for i, raw := range c.Members {
		m, err := decodeEvaluable(raw, depth+1)
		if err != nil {
			return nil, fmt.Errorf("policyeval: composition %s member %d: %w", c.ID, i, err)
		}
		members = append(members, m)
	}
	if c.Mode == CompositionOverride && members[0].PolicyType() != c.Type {
		return nil, fmt.Errorf("policyeval: override composition %s is type %q, its decided member is type %q", c.ID, c.Type, members[0].PolicyType())
	}
	return members, nil
}

// Decide re-runs the combined decision: every member through its own Decide (an and/or member that cannot be decided fails the whole
// decision closed, as the node's composed evaluation does), combined by Combine, or the decided member and its override by Precedence.
func (c *CompositionDocument) Decide(ctx EvalContext) (Outcome, error) {
	members, err := validateComposition(c, 0)
	if err != nil {
		return Outcome{}, err
	}
	if c.Mode == CompositionOverride {
		decided, err := members[0].Decide(ctx)
		if err != nil {
			return Outcome{}, fmt.Errorf("policyeval: override composition %s: the decided member: %w", c.ID, err)
		}
		out, _ := Precedence(decided, func() (Outcome, error) { return members[1].Decide(ctx) })
		return out, nil
	}
	outcomes := make([]Outcome, 0, len(members))
	for i, m := range members {
		o, err := m.Decide(ctx)
		if err != nil {
			return Outcome{}, fmt.Errorf("policyeval: composition %s member %d: %w", c.ID, i, err)
		}
		outcomes = append(outcomes, o)
	}
	out, _, err := Combine(c.Mode, outcomes)
	return out, err
}

// NoPolicyDocument is the exact content of the registry's no-policy default for a type (infrix-core L3042 (b)): no rules, the registry's
// default effect. A decision the default made re-runs from it to that effect with no matched rule, exactly as the registry decided it.
func NoPolicyDocument(policyType string, defaultEffect Effect) *PolicyDocument {
	return &PolicyDocument{ID: "system:no-policy-default:" + policyType, Name: "No policy registered: the registry's default effect", Type: policyType,
		DefaultEffect: defaultEffect, Rules: []DocumentRule{}}
}
