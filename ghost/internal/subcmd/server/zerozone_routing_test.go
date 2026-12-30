package server

import "testing"

func TestDirectZerozoneModules(t *testing.T) {
	for _, tc := range []struct {
		sources []string
		direct  bool
	}{
		{nil, false},
		{[]string{"zerozone_domain"}, true},
		{[]string{"zerozone_code"}, true},
		{[]string{"zerozone_domain", "zerozone_code"}, true},
		{[]string{"zerozone_extra"}, false},
		{[]string{"zerozone_code", "company"}, false},
	} {
		if got := directZerozoneModules(tc.sources); got != tc.direct {
			t.Fatalf("sources=%v: direct=%v want=%v", tc.sources, got, tc.direct)
		}
	}
}
