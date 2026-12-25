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

// Only protector identifiers and encryption metadata go into inventory.
func volumeInfo(obj *ole.IDispatch) map[string]interface{} {
	if obj == nil {
		return nil
	}
	drive := valueOf(obj, "DriveLetter")
	if drive == nil {
		return nil
	}
	defer drive.Clear()
	letter, ok := drive.Value().(string)
	if !ok || len(letter) != 2 {
		return nil
	}
	info := map[string]interface{}{"DriveLetter": strings.ToUpper(letter)}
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
	rows, err := oleutil.CallMethod(conn.ToIDispatch(), "ExecQuery", "SELECT * FROM Win32_EncryptableVolume WHERE DriveLetter IS NOT NULL")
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
