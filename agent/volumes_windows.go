package agent

import (
	"runtime"
	"strings"

	"github.com/go-ole/go-ole"
	"github.com/go-ole/go-ole/oleutil"
)

func valueOf(obj *ole.IDispatch, key string) *ole.VARIANT {
	if obj == nil {
		return nil
	}
	prop, err := oleutil.GetProperty(obj, key)
	if err != nil {
		return nil
	}
	return prop
}

func volumeProperty(obj *ole.IDispatch, method, property string) *ole.VARIANT {
	r, err := oleutil.CallMethod(obj, "ExecMethod_", method)
	if err != nil {
		return nil
	}
	defer r.Clear()
	result := valueOf(r.ToIDispatch(), "ReturnValue")
	if result == nil {
		return nil
	}
	defer result.Clear()
	if result.Val != 0 {
		return nil
	}
	return valueOf(r.ToIDispatch(), property)
}

func volumeText(obj *ole.IDispatch, name string) string {
	prop := valueOf(obj, name)
	if prop == nil {
		return ""
	}
	defer prop.Clear()
	s, _ := prop.Value().(string)
	return s
}

// Ask Windows only for identifiers of numerical recovery protectors (type 3).
// If the provider is inaccessible we report unknown rather than zero.
func recoveryIDs(obj *ole.IDispatch) ([]string, bool) {
	methods := valueOf(obj, "Methods_")
	if methods == nil {
		return nil, false
	}
	defer methods.Clear()
	if methods.ToIDispatch() == nil {
		return nil, false
	}
	method, err := oleutil.CallMethod(methods.ToIDispatch(), "Item", "GetKeyProtectors")
	if err != nil {
		return nil, false
	}
	defer method.Clear()
	schema := valueOf(method.ToIDispatch(), "InParameters")
	if schema == nil {
		return nil, false
	}
	defer schema.Clear()
	if schema.ToIDispatch() == nil {
		return nil, false
	}
	input, err := oleutil.CallMethod(schema.ToIDispatch(), "SpawnInstance_")
	if err != nil {
		return nil, false
	}
	defer input.Clear()
	if input.ToIDispatch() == nil {
		return nil, false
	}
	result, err := oleutil.PutProperty(input.ToIDispatch(), "KeyProtectorType", int32(3))
	if err != nil {
		return nil, false
	}
	if result != nil {
		result.Clear()
	}
	response, err := oleutil.CallMethod(obj, "ExecMethod_", "GetKeyProtectors", input.ToIDispatch())
	if err != nil {
		return nil, false
	}
	defer response.Clear()
	code := valueOf(response.ToIDispatch(), "ReturnValue")
	if code == nil {
		return nil, false
	}
	defer code.Clear()
	if code.Val != 0 {
		return nil, false
	}
	ids := valueOf(response.ToIDispatch(), "VolumeKeyProtectorID")
	if ids == nil {
		return nil, false
	}
	defer ids.Clear()
	list := ids.ToArray()
	if list == nil {
		return nil, false
	}
	out := []string{}
	for _, item := range list.ToValueArray() {
		raw, ok := item.(string)
		id := normalizedGUID(raw)
		if !ok || id == "" {
			return nil, false
		}
		out = append(out, id)
	}
	return out, true
}

// Only protector identifiers and encryption metadata go into inventory.
func volumeInfo(obj *ole.IDispatch) map[string]interface{} {
	if obj == nil {
		return nil
	}
	letter := strings.ToUpper(volumeText(obj, "DriveLetter"))
	if len(letter) != 2 || letter[0] < 'A' || letter[0] > 'Z' || letter[1] != ':' {
		letter = ""
	}
	info := map[string]interface{}{"DriveLetter": strings.ToUpper(letter)}
	if id := volumeGUID(volumeText(obj, "PersistentVolumeID"), volumeText(obj, "DeviceID")); id != "" {
		info["VolumeID"] = id
	}
	if ids, known := recoveryIDs(obj); known {
		info["RecoveryProtectors"] = ids
	}
	for _, p := range []string{"ConversionStatus", "ProtectionStatus", "EncryptionMethod"} {
		if value := volumeProperty(obj, "Get"+p, p); value != nil {
			info[p] = uint32(value.Val)
			value.Clear()
		}
	}
	// Use the provider's default type (all) and never request key material.
	if ids := volumeProperty(obj, "GetKeyProtectors", "VolumeKeyProtectorID"); ids != nil {
		defer ids.Clear()
		if list := ids.ToArray(); list != nil {
			keys := []string{}
			for _, item := range list.ToValueArray() {
				if s, ok := item.(string); ok {
					keys = append(keys, strings.ToUpper(strings.Trim(s, "{}")))
				}
			}
			info["Protectors"] = keys
		}
	}
	return info
}

func volumeInventory() (vols []map[string]interface{}, ok bool) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if ole.CoInitializeEx(0, ole.COINIT_MULTITHREADED) != nil {
		return nil, false
	}
	defer ole.CoUninitialize()
	loc, err := oleutil.CreateObject("WbemScripting.SWbemLocator")
	if err != nil {
		return nil, false
	}
	defer loc.Release()
	disp, err := loc.QueryInterface(ole.IID_IDispatch)
	if err != nil {
		return nil, false
	}
	defer disp.Release()
	conn, err := oleutil.CallMethod(disp, "ConnectServer", ".", `root\CIMV2\Security\MicrosoftVolumeEncryption`)
	if err != nil {
		return nil, false
	}
	defer conn.Clear()
	rows, err := oleutil.CallMethod(conn.ToIDispatch(), "ExecQuery", "SELECT * FROM Win32_EncryptableVolume")
	if err != nil {
		return nil, false
	}
	defer rows.Clear()
	vols = []map[string]interface{}{}
	err = oleutil.ForEach(rows.ToIDispatch(), func(row *ole.VARIANT) error {
		if v := volumeInfo(row.ToIDispatch()); v != nil {
			vols = append(vols, v)
		}
		return nil
	})
	return vols, err == nil
}
