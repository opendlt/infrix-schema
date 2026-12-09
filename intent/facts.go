// Copyright 2026 The Infrix Authors
//
// Use of this source code is governed by an MIT-style
// license that can be found in the LICENSE file or at
// https://opensource.org/licenses/MIT.

package intent

// The intent's own facts the intent:: policy operands answer (infrix-core L3328): ONE definition, read by the node's eval contexts at
// admission and at the plan gate, and carried in the policy subject a verifier re-runs a bundle's policies over.

// AssetCount is the number of assets the goal names, source and target (intent::asset_count).
func (g IntentGoal) AssetCount() int { return len(g.SourceAssets) + len(g.TargetAssets) }

// Count is the number of constraints the intent sets (intent::constraint_count): each member that holds a value (a non-zero bound, a
// non-empty decimal, a list with members), so an intent that states no constraint counts 0. Every member of IntentConstraints is counted
// (TestEveryConstraintIsCounted holds a member added later to it).
func (c IntentConstraints) Count() int {
	n := 0
	for _, set := range []bool{
		c.MinOutput != 0, c.MinOutputDecimal != "", c.MaxGas != 0, c.MaxCredits != 0, c.MinConfidence != 0, c.MinAverageConfidence != 0,
		c.MaxSteps != 0, c.MaxSlippage != 0, len(c.RequiredContracts) > 0, len(c.ExcludedContracts) > 0, c.Deadline != 0,
		len(c.AllowedImmuneStates) > 0,
	} {
		if set {
			n++
		}
	}
	return n
}
