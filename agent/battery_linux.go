package agent

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

func readBatteryStatus() batteryStatus {
	return linuxBatteryStatus("/sys/class/power_supply")
}

func sysfsValue(dir, field string) string {
	data, err := os.ReadFile(filepath.Join(dir, field))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(data))
}

func linuxBatteryStatus(root string) batteryStatus {
	supplies, err := os.ReadDir(root)
	if err != nil {
		return batteryStatus{State: "unknown"}
	}
	var present, charging, discharging, acKnown, onAC bool
	var total, count int
	for _, supply := range supplies {
		dir := filepath.Join(root, supply.Name())
		if sysfsValue(dir, "scope") == "Device" {
			continue
		}
		switch sysfsValue(dir, "type") {
		case "Battery":
			if sysfsValue(dir, "present") == "0" {
				continue
			}
			present = true
			switch sysfsValue(dir, "status") {
			case "Charging":
				charging = true
			case "Discharging":
				discharging = true
			}
			value, err := strconv.Atoi(sysfsValue(dir, "capacity"))
			if err == nil && batteryPercent(value) != nil {
				total += value
				count++
			}
		case "Mains", "USB", "USB_C", "USB_PD", "USB_PD_DRP", "Wireless":
			switch sysfsValue(dir, "online") {
			case "0":
				acKnown = true
			case "1":
				acKnown = true
				onAC = true
			}
		}
	}
	var percent *int
	if count > 0 {
		percent = batteryPercent((total + count/2) / count)
	}
	if !acKnown && (charging || discharging) {
		acKnown = true
		onAC = charging
	}
	if !acKnown {
		return batteryStatus{State: "unknown", Percent: percent}
	}
	return getBatteryStatus(onAC, charging, present, percent)
}
