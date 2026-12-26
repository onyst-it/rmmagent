package agent

import (
	"runtime"
	"time"

	"github.com/StackExchange/wmi"
	"github.com/go-ole/go-ole"
	"github.com/go-ole/go-ole/oleutil"
	"golang.org/x/sys/windows/registry"
)

const tpmNS = `root\CIMV2\Security\MicrosoftTpm`

// Query the TPM provider's readiness result directly. Enabled or activated
// alone is insufficient. Unsupported providers return no value.
func tpmReady() (bool, bool) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if ole.CoInitializeEx(0, ole.COINIT_MULTITHREADED) != nil {
		return false, false
	}
	defer ole.CoUninitialize()
	loc, err := oleutil.CreateObject("WbemScripting.SWbemLocator")
	if err != nil {
		return false, false
	}
	defer loc.Release()
	disp, err := loc.QueryInterface(ole.IID_IDispatch)
	if err != nil {
		return false, false
	}
	defer disp.Release()
	conn, err := oleutil.CallMethod(disp, "ConnectServer", ".", tpmNS)
	if err != nil {
		return false, false
	}
	defer conn.Clear()
	obj, err := oleutil.CallMethod(conn.ToIDispatch(), "Get", "Win32_Tpm=@")
	if err != nil {
		return false, false
	}
	defer obj.Clear()
	result, err := oleutil.CallMethod(obj.ToIDispatch(), "ExecMethod_", "IsReady")
	if err != nil {
		return false, false
	}
	defer result.Clear()
	status, err := oleutil.GetProperty(result.ToIDispatch(), "ReturnValue")
	if err != nil {
		return false, false
	}
	defer status.Clear()
	if status.Val != 0 {
		return false, false
	}
	value, err := oleutil.GetProperty(result.ToIDispatch(), "IsReady")
	if err != nil {
		return false, false
	}
	defer value.Clear()
	b, ok := value.Value().(bool)
	return b, ok
}

func windowsReport(agentID string) map[string]interface{} {
	report := windowsOverview()
	attachEscrow(report, agentID)
	return report
}

func (a *Agent) runWindowsOverview() {
	for {
		report := windowsReport(a.AgentID)
		res, err := a.rClient.R().SetBody(report).Post("/api/v3/windows-overview/")
		if err == nil && res.IsSuccess() {
			time.Sleep(time.Hour)
		} else {
			time.Sleep(5 * time.Minute)
		}
	}
}

func windowsOverview() map[string]interface{} {
	out := map[string]interface{}{"collected": time.Now().UTC().Format(time.RFC3339)}
	// Report explicit local opt-ins only. Never read a journal or key here.
	if k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\ONYST\CredentialRotation`, registry.QUERY_VALUE); err == nil {
		for _, kind := range []string{"admin", "rustdesk"} {
			value, _, err := k.GetIntegerValue(kind + "Enabled")
			out[kind+"_rotation_enabled"] = err == nil && value == 1
		}
		k.Close()
	}
	var chips []struct{ SpecVersion string }
	if wmi.Query("SELECT SpecVersion FROM Win32_Tpm", &chips, ".", tpmNS) == nil {
		out["tpm_present"] = len(chips) > 0
		if len(chips) > 0 {
			out["tpm_version"] = chips[0].SpecVersion
			if ready, ok := tpmReady(); ok {
				out["tpm_ready"] = ready
			}
		}
	}
	if v, ok := volumeInventory(); ok {
		out["volumes"] = v
	}
	addSystemInventory(out)
	return out
}
