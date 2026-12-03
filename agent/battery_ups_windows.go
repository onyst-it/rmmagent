package agent

import (
	"unsafe"

	"golang.org/x/sys/windows"
)

// Windows battery class interface and read-only IOCTLs from Batclass.h.
var batteryInterface = windows.GUID{
	Data1: 0x72631e54,
	Data2: 0x78a4,
	Data3: 0x11d0,
	Data4: [8]byte{0xbc, 0xf7, 0x00, 0xaa, 0x00, 0xb7, 0xb3, 0x2a},
}

var (
	cfgmgr                      = windows.NewLazySystemDLL("cfgmgr32.dll")
	getBatteryInterfaceListSize = cfgmgr.NewProc("CM_Get_Device_Interface_List_SizeW")
	getBatteryInterfaceList     = cfgmgr.NewProc("CM_Get_Device_Interface_ListW")
)

const (
	batteryQueryTag         = 0x294040
	batteryQueryInformation = 0x294044
	batteryQueryStatus      = 0x29404c

	batterySystemBattery = 0x80000000
	batteryShortTerm     = 0x20000000
	batteryOnline        = 0x1
	batteryDischarging   = 0x2
	batteryCharging      = 0x4
	batteryUnknownValue  = 0xffffffff
)

type batteryQuery struct {
	tag, informationLevel uint32
	atRate                int32
}

type batteryInformation struct {
	capabilities                 uint32
	technology                   uint8
	reserved                     [3]uint8
	chemistry                    [4]uint8
	designedCapacity             uint32
	fullChargedCapacity          uint32
	defaultAlert1, defaultAlert2 uint32
	criticalBias, cycleCount     uint32
}

type batteryWaitStatus struct {
	tag, timeout, powerState, lowCapacity, highCapacity uint32
}

type batteryReading struct {
	powerState, capacity, voltage uint32
	rate                          int32
}

// Prefer the normal system report when the computer has an internal battery.
func readWindowsUPS() (batteryStatus, bool) {
	var status batteryStatus
	found := false
	for _, path := range windowsBatteryInterfaces() {
		capabilities, reading := readWindowsBatteryDevice(path)
		if capabilities&batterySystemBattery == 0 {
			continue
		}
		if capabilities&batteryShortTerm == 0 {
			return batteryStatus{}, false
		}
		if !found || reading.State == "on_battery" || status.State == "unknown" {
			status = reading
			found = true
		}
	}
	return status, found
}

func windowsBatteryInterfaces() []string {
	guid := &batteryInterface
	for attempt := 0; attempt < 3; attempt++ {
		var size uint32
		code, _, _ := getBatteryInterfaceListSize.Call(
			uintptr(unsafe.Pointer(&size)), uintptr(unsafe.Pointer(guid)), 0,
			windows.CM_GET_DEVICE_INTERFACE_LIST_PRESENT,
		)
		if code != uintptr(windows.CR_SUCCESS) || size < 2 {
			return nil
		}
		data := make([]uint16, size)
		code, _, _ = getBatteryInterfaceList.Call(
			uintptr(unsafe.Pointer(guid)), 0, uintptr(unsafe.Pointer(&data[0])),
			uintptr(size), windows.CM_GET_DEVICE_INTERFACE_LIST_PRESENT,
		)
		if code == uintptr(windows.CR_BUFFER_SMALL) {
			// A USB device can appear between the size and list requests.
			continue
		}
		if code != uintptr(windows.CR_SUCCESS) {
			return nil
		}
		var paths []string
		start := 0
		for end, char := range data {
			if char != 0 {
				continue
			}
			if end == start {
				break
			}
			paths = append(paths, windows.UTF16ToString(data[start:end]))
			start = end + 1
		}
		return paths
	}
	return nil
}

func readWindowsBatteryDevice(path string) (uint32, batteryStatus) {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return 0, batteryStatus{}
	}
	device, err := windows.CreateFile(
		name, windows.GENERIC_READ, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE,
		nil, windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL, 0,
	)
	if err != nil {
		return 0, batteryStatus{}
	}
	defer windows.CloseHandle(device)

	var tag uint32
	if !batteryDeviceQuery(device, batteryQueryTag, uint32(0), &tag) || tag == 0 {
		return 0, batteryStatus{}
	}
	var info batteryInformation
	if !batteryDeviceQuery(device, batteryQueryInformation, batteryQuery{tag: tag}, &info) {
		return 0, batteryStatus{}
	}
	if info.capabilities&(batterySystemBattery|batteryShortTerm) != batterySystemBattery|batteryShortTerm {
		return info.capabilities, batteryStatus{}
	}
	var reading batteryReading
	if !batteryDeviceQuery(device, batteryQueryStatus, batteryWaitStatus{tag: tag}, &reading) {
		return info.capabilities, batteryStatus{State: "unknown", Source: "ups"}
	}
	return info.capabilities, windowsUPSStatus(reading, info.fullChargedCapacity)
}

func batteryDeviceQuery[Input, Output any](device windows.Handle, code uint32, input Input, output *Output) bool {
	var received uint32
	outputSize := uint32(unsafe.Sizeof(*output))
	err := windows.DeviceIoControl(
		device, code, (*byte)(unsafe.Pointer(&input)), uint32(unsafe.Sizeof(input)),
		(*byte)(unsafe.Pointer(output)), outputSize, &received, nil,
	)
	return err == nil && received == outputSize
}

func windowsUPSStatus(reading batteryReading, fullCharge uint32) batteryStatus {
	status := batteryStatus{State: "unknown", Source: "ups"}
	switch {
	case reading.powerState&batteryCharging != 0:
		status.State = "charging"
	case reading.powerState&batteryOnline != 0:
		status.State = "plugged_in"
	case reading.powerState&batteryDischarging != 0:
		status.State = "on_battery"
	}
	if fullCharge != 0 && fullCharge != batteryUnknownValue && reading.capacity != batteryUnknownValue {
		capacity := reading.capacity
		if capacity > fullCharge {
			capacity = fullCharge
		}
		full := uint64(fullCharge)
		status.Percent = batteryPercent(int((uint64(capacity)*100 + full/2) / full))
	}
	return status
}
