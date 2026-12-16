// Copyright 2026 The Infrix Authors
//
// Use of this source code is governed by an MIT-style
// license that can be found in the LICENSE file or at
// https://opensource.org/licenses/MIT.

package policyeval

import (
	"errors"
	"fmt"
	"strings"
)

// THE EMERGENCY OVERRIDE IN CONTENT FORM (infrix-core L3042, 2c-28dv). The seeded emergency override rule ("the holder of a REVIEWED,
// in-force emergency_admin emergency binding whose scope covers the act's account is admitted past a governance denial") was a Go function,
// so a decision it admitted had no content form and no verifier could re-run it. actor::emergency_admin() is that question as an operand:
// the node answers it over its role registry (infrix-core policybaseline.HoldsReviewedEmergencyAdmin), the verifier over the holder's
// emergency bindings a role registry proof commits to (evidence.RoleRecordLeaf.Emergency), both through EmergencyAdminCovers.

// RoleEmergencyAdmin is the role an emergency override is held through (infrix-core role.RoleEmergencyAdmin).
const RoleEmergencyAdmin = "emergency_admin"

// EmergencyBinding is one emergency role binding of a holder as the override reads it: the role, the binding's lifecycle state, whether it
// is an emergency binding, its emergency review status and its scope. evidence.EmergencyBinding is the same record as a registry leaf
// commits to it (the two convert one to the other).
type EmergencyBinding struct {
	Role         string
	State        string
	IsEmergency  bool
	ReviewStatus string
	ScopeType    string
	ScopeTarget  string
}

// EmergencyAdminCovers is THE predicate the override decides by, on the node and in the verifier: b is an emergency_admin binding that is
// active, an emergency binding, REVIEWED, scoped to a target (emergency roles are never global), and its scope covers target, the account the
// act is about: target is the scope target itself or under it. An act with no target is never covered.
func EmergencyAdminCovers(b EmergencyBinding, target string) bool {
	target = strings.TrimSpace(target)
	scope := strings.TrimSpace(b.ScopeTarget)
	if target == "" || scope == "" {
		return false
	}
	if !strings.EqualFold(strings.TrimSpace(b.Role), RoleEmergencyAdmin) || b.State != "active" || !b.IsEmergency || b.ReviewStatus != "reviewed" {
		return false
	}
	return strings.EqualFold(target, scope) || strings.HasPrefix(strings.ToLower(target), strings.ToLower(strings.TrimSuffix(scope, "/"))+"/")
}

// ResolveActorEmergencyAdmin is actor::emergency_admin(): TruthOperand(one of the actor's emergency bindings covers target, the
// evaluation's scope::contract). The operand takes no argument: the binding must cover the account the evaluation is about, never one a
// rule names.
func ResolveActorEmergencyAdmin(bindings []EmergencyBinding, target string, args []string) (any, error) {
	if len(args) != 0 {
		return nil, fmt.Errorf("actor::emergency_admin takes no argument, not %d: it asks about the evaluation's own account", len(args))
	}
	for _, b := range bindings {
		if EmergencyAdminCovers(b, target) {
			return TruthOperand(true), nil
		}
	}
	return TruthOperand(false), nil
}

// ErrEmergencyNotProven is the verifier's refusal of actor::emergency_admin for an actor no verified role registry proof covers.
var ErrEmergencyNotProven = errors.New("the actor's emergency bindings are not proven against the bundle's state root")
