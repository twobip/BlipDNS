package control

import (
	"fmt"
	"reflect"
	"testing"
)

func TestBlocklistScopeValidation(t *testing.T) {
	valid := []BlocklistScope{
		{},
		{Mode: "all_devices"},
		{Mode: "all_groups"},
		{Mode: "groups"},
		{Mode: "groups", Groups: []string{"kids", "guest"}},
	}
	for i, s := range valid {
		if err := ValidateBlocklistScope(s); err != nil {
			t.Errorf("valid[%d] %+v: %v", i, s, err)
		}
	}

	tooMany := make([]string, maxClientGroups+1)
	for i := range tooMany {
		tooMany[i] = fmt.Sprintf("g%d", i)
	}
	invalid := []BlocklistScope{
		{Mode: "bogus"},
		{Mode: "all_devices", Groups: []string{"kids"}},
		{Mode: "all_groups", Groups: []string{"kids"}},
		{Mode: "groups", Groups: []string{"bad id"}},
		{Mode: "groups", Groups: []string{"kids", "kids"}},
		{Mode: "groups", Groups: tooMany},
	}
	for i, s := range invalid {
		if err := ValidateBlocklistScope(s); err == nil {
			t.Errorf("invalid[%d] %+v: accepted", i, s)
		}
	}
}

func TestNormalizeBlocklistScope(t *testing.T) {
	if got := NormalizeBlocklistScope(BlocklistScope{}); !reflect.DeepEqual(got, BlocklistScope{Mode: "all_devices"}) {
		t.Errorf("empty normalize = %+v, want all_devices", got)
	}
	in := BlocklistScope{Mode: " groups ", Groups: []string{"b", " a "}}
	got := NormalizeBlocklistScope(in)
	want := BlocklistScope{Mode: "groups", Groups: []string{"a", "b"}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("normalize = %+v, want %+v", got, want)
	}
	// Mutating the normalized slice must not alias the input.
	got.Groups[0] = "changed"
	if in.Groups[1] != " a " {
		t.Errorf("normalize aliased input groups: %+v", in.Groups)
	}
}

func TestBlocklistScopeHash(t *testing.T) {
	if BlocklistScopeHash(BlocklistScope{}) != BlocklistScopeHash(BlocklistScope{Mode: "all_devices"}) {
		t.Error("empty and all_devices hashes differ")
	}
	a := BlocklistScope{Mode: "groups", Groups: []string{"b", "a"}}
	b := BlocklistScope{Mode: "groups", Groups: []string{"a", "b"}}
	if BlocklistScopeHash(a) != BlocklistScopeHash(b) {
		t.Error("group order changed hash")
	}
	if BlocklistScopeHash(BlocklistScope{Mode: "all_groups"}) == BlocklistScopeHash(BlocklistScope{}) {
		t.Error("mode change did not change hash")
	}
	if BlocklistScopeHash(BlocklistScope{Mode: "groups", Groups: []string{"a"}}) == BlocklistScopeHash(BlocklistScope{Mode: "groups", Groups: []string{"b"}}) {
		t.Error("group change did not change hash")
	}
}
