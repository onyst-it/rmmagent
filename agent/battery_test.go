package agent

import "testing"

func TestBatteryStatus(t *testing.T) {
	percent := batteryPercent(0)
	if percent == nil || *percent != 0 || batteryPercent(255) != nil {
		t.Fatal("valid zero and unknown percentages must remain distinct")
	}
	tests := []struct {
		ac, charging, present bool
		state                 string
	}{
		{true, true, true, "charging"},
		{true, false, true, "plugged_in"},
		{false, false, true, "on_battery"},
		{true, false, false, "no_battery"},
		{false, false, false, "unknown"},
	}
	for _, tt := range tests {
		status := getBatteryStatus(tt.ac, tt.charging, tt.present, percent)
		if status.State != tt.state || (status.Percent != nil) != tt.present {
			t.Errorf("got %#v, want state %s and presence %t", status, tt.state, tt.present)
		}
	}
}
