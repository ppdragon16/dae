// SPDX-License-Identifier: AGPL-3.0-only

package config_parser

import "testing"

func TestNewSectionItemSetsSectionType(t *testing.T) {
	item := NewSectionItem(&Section{Name: "global"})
	if item.Type != ItemType_Section {
		t.Fatalf("NewSectionItem().Type = %v, want ItemType_Section", item.Type)
	}
}
