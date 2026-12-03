package agent

import (
	"unsafe"

	"golang.org/x/sys/windows"
)

var getSystemPowerStatus = windows.NewLazySystemDLL("kernel32.dll").NewProc("GetSystemPowerStatus")

type systemPowerStatus struct {
	ACLineStatus        uint8
	BatteryFlag         uint8
	BatteryLifePercent  uint8
	SystemStatusFlag    uint8
	BatteryLifeTime     uint32
	BatteryFullLifeTime uint32
}

func readBatteryStatus() batteryStatus {
	if ups, ok := readWindowsUPS(); ok {
		return ups
	}
	var power systemPowerStatus
	result, _, _ := getSystemPowerStatus.Call(uintptr(unsafe.Pointer(&power)))
	if result == 0 {
		return batteryStatus{State: "unknown"}
	}
	return windowsBatteryStatus(power)
}

func windowsBatteryStatus(power systemPowerStatus) batteryStatus {
	if power.BatteryFlag != 255 && power.BatteryFlag&128 != 0 {
		return batteryStatus{State: "no_battery"}
	}
	if power.BatteryFlag == 255 || power.ACLineStatus > 1 {
		return batteryStatus{State: "unknown", Percent: batteryPercent(int(power.BatteryLifePercent))}
	}
	return getBatteryStatus(
		power.ACLineStatus == 1,
		power.BatteryFlag&8 != 0,
		power.BatteryFlag&128 == 0,
		batteryPercent(int(power.BatteryLifePercent)),
	)
}
