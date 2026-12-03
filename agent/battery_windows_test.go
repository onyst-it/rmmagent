package agent

import "testing"

func TestWindowsUPSStatus(t *testing.T) {
	for _, tt := range []struct {
		name          string
		flags         uint32
		capacity      uint32
		fullCharge    uint32
		state         string
		percent       int
	}{
		{"desktop UPS on utility power", batteryOnline, 200, 200, "plugged_in", 100},
		{"UPS on backup power", batteryDischarging, 75, 200, "on_battery", 38},
		{"UPS recharging", batteryOnline | batteryCharging, 0, 200, "charging", 0},
		{"UPS charge exceeds rated full capacity", batteryOnline, 203, 200, "plugged_in", 100},
		{"UPS without capacity sensor", batteryOnline, batteryUnknownValue, 200, "plugged_in", -1},
		{"UPS without reported power state", 0, 199, 0, "unknown", -1},
	} {
		t.Run(tt.name, func(t *testing.T) {
			status := windowsUPSStatus(batteryReading{powerState: tt.flags, capacity: tt.capacity}, tt.fullCharge)
			percent := -1
			if status.Percent != nil {
				percent = *status.Percent
			}
			if status.State != tt.state || percent != tt.percent || status.Source != "ups" {
				t.Errorf("got %s at %d%% from %q, want %s at %d%% from UPS", status.State, percent, status.Source, tt.state, tt.percent)
			}
		})
	}
}

func TestWindowsComputerWithoutSystemBattery(t *testing.T) {
	status := windowsBatteryStatus(systemPowerStatus{ACLineStatus: 255, BatteryFlag: 128, BatteryLifePercent: 255})
	if status.State != "no_battery" || status.Percent != nil {
		t.Errorf("got %#v, want no system battery", status)
	}
}
