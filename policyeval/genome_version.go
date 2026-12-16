// Copyright 2026 The Infrix Authors
//
// Use of this source code is governed by an MIT-style
// license that can be found in the LICENSE file or at
// https://opensource.org/licenses/MIT.

package policyeval

import (
	"fmt"
	"strconv"
	"strings"
)

// THE GENOME VERSION GATE IN CONTENT FORM (infrix-core L3514, 2c-28ff). The genome version gate was a Go function rule comparing a
// contract's component version with a minimum the hash the approvers sign did not cover. genome::version_below(component, minVersion) is that
// comparison as an operand, and SemverLess is the one comparison the node answers it with.

// SemverComponents parses v as major.minor.patch, with an optional leading "v" and an optional pre-release or build suffix after the patch
// ("1.2.3-rc.1", "1.2.3+build"), which the comparison does not order. Anything else is refused.
func SemverComponents(v string) ([3]uint64, error) {
	var out [3]uint64
	s := strings.TrimPrefix(strings.TrimSpace(v), "v")
	if i := strings.IndexAny(s, "+-"); i >= 0 {
		s = s[:i]
	}
	parts := strings.Split(s, ".")
	if len(parts) != 3 {
		return out, fmt.Errorf("version %q is not major.minor.patch", v)
	}
	for i, p := range parts {
		n, err := strconv.ParseUint(p, 10, 64)
		if err != nil {
			return out, fmt.Errorf("version %q: %q is not a whole number", v, p)
		}
		out[i] = n
	}
	return out, nil
}

// SemverLess reports whether version is below min, comparing major, minor and patch numerically. Either side that is not a version is an
// error, never an answer: a gate that cannot read a version has not shown the version is high enough.
func SemverLess(version, min string) (bool, error) {
	a, err := SemverComponents(version)
	if err != nil {
		return false, err
	}
	b, err := SemverComponents(min)
	if err != nil {
		return false, fmt.Errorf("minimum: %w", err)
	}
	for i := range a {
		if a[i] != b[i] {
			return a[i] < b[i], nil
		}
	}
	return false, nil
}
