package agent

import "testing"

func TestCompareStableAgentVersions(t *testing.T) {
	for _, test := range []struct {
		current, target string
		order           int
		valid           bool
	}{
		{"2.12.0.1", "2.12.0.2", -1, true},
		{"2.12.0.9", "2.12.0.10", -1, true},
		{"2.12.0.2", "2.12.1.0", -1, true},
		{"1.6.1.4", "1.6.2.0", -1, true},
		{"v2.12.0", "2.12.0.0", 0, true},
		{"2.12.0.0", "2.12.0", 0, true},
		{"2.12.0.2", "2.12.0", 1, true},
		{"2.12.0-dev", "2.12.0.1", 0, false},
		{"2.12.0.1", "2.12.0.b", 0, false},
	} {
		order, valid := compareStableAgentVersions(test.current, test.target)
		if order != test.order || valid != test.valid {
			t.Errorf("compare %s with %s = %d, %t; want %d, %t",
				test.current, test.target, order, valid, test.order, test.valid)
		}
	}
}
