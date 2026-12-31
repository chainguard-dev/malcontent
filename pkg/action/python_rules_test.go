// Copyright 2026 Chainguard, Inc.
// SPDX-License-Identifier: Apache-2.0

package action

import (
	"maps"
	"slices"
	"testing"
)

// TestDynamicRequireDoubleObscured holds that a require() given a hidden name
// is reported, and that a condition, as Solidity's require() takes one, is not.
// Every fixture is named .py, so that only its text decides.
func TestDynamicRequireDoubleObscured(t *testing.T) {
	t.Parallel()
	const rule = "dynamic_require_double_obscured"

	tests := []struct {
		file    string
		content string
		want    bool
	}{
		{"shim.py", "m = require(b64d('b3M1'))\nm.system('id')\n", true},
		{"shim_message.py", "m = require(d3c('YWJj1'), 'quiet')\n", true},
		{"text.py", "load(require(b64d(\"L3RtcC8x\")), 'x');\n", true},
		{"variable.py", "x = require(d3c0de(name1));\n", true},
		{"nested.py", "x = require(d3c0de(n1.a(k2)));\n", true},
		{"beside_condition.py", "require(_isERC721(address(0), to), \"no\");\nx = require(d3c0de(name1));\n", true},

		{"message.py", "require(_isERC721(address(0), to), \"ERC721: not a receiver\");\n", false},
		{"message_next_line.py", "require(_isOwner2(ownerOf(t1), to),\n    'not the owner');\n", false},
		{"compared.py", "require(uint256(s) <= 0x7FFFFFFF, \"ECDSA: invalid signature\");\n", false},
		{"compared_nested.py", "require(uint256(uint160(to)) > 18 && to.code.length == 0);\n", false},
		{"custom_error.py", "require(bytes1(lenChunk) != 0x00, RLPInvalidEncoding());\n", false},
	}

	td := t.TempDir()
	root := scanTestOpenRoot(t, td)
	for _, tt := range tests {
		if err := root.WriteFile(tt.file, []byte(tt.content), 0o600); err != nil {
			t.Fatalf("write fixture %s: %v", tt.file, err)
		}
	}
	got := scanRuleNames(t, td)

	for _, tt := range tests {
		t.Run(tt.file, func(t *testing.T) {
			t.Parallel()
			names := got[tt.file]
			if _, ok := names[rule]; ok != tt.want {
				t.Errorf("%s rules: got = %v, want %q among them: %v", tt.file, slices.Sorted(maps.Keys(names)), rule, tt.want)
			}
		})
	}
}
