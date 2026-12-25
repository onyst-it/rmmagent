package agent

import (
	"os"
	"strings"
	"unsafe"

	"github.com/StackExchange/wmi"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

type adminMember struct{ Account, Type, Source string }

func administratorInventory() ([]adminMember, bool) {
	// Localized builtin Administrators alias. Only direct members are inventoried.
	sid, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		return nil, false
	}
	name, _, _, err := sid.LookupAccount("")
	if err != nil {
		return nil, false
	}
	alias, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return nil, false
	}
	type entry struct {
		Sid  *windows.SID
		Kind uint32
		Name *uint16
	}
	var buf *byte
	var count, total uint32
	proc := windows.NewLazySystemDLL("netapi32.dll").NewProc("NetLocalGroupGetMembers")
	rc, _, _ := proc.Call(0, uintptr(unsafe.Pointer(alias)), 2, uintptr(unsafe.Pointer(&buf)), 0xffffffff, uintptr(unsafe.Pointer(&count)), uintptr(unsafe.Pointer(&total)), 0)
	if buf != nil {
		defer windows.NetApiBufferFree(buf)
	}
	if rc != 0 || count > 2048 || (count > 0 && buf == nil) {
		return nil, false
	}
	computer, _ := os.Hostname()
	result := []adminMember{}
	for _, m := range unsafe.Slice((*entry)(unsafe.Pointer(buf)), count) {
		account := windows.UTF16PtrToString(m.Name)
		if account == "" {
			continue
		}
		source, _, ok := strings.Cut(account, "\\")
		if !ok {
			source = "Unresolved"
		} else if strings.EqualFold(source, computer) {
			source = "Local"
		}
		kind := map[uint32]string{1: "User", 2: "Group", 3: "Domain", 4: "Local group", 9: "Computer"}[m.Kind]
		if kind == "" {
			kind = "Other"
		}
		result = append(result, adminMember{account, kind, source})
	}
	return result, true
}

func inventoryString(path, key string) string {
	handle, err := registry.OpenKey(registry.LOCAL_MACHINE, path, registry.QUERY_VALUE|registry.WOW64_64KEY)
	if err != nil {
		return ""
	}
	defer handle.Close()
	value, _, _ := handle.GetStringValue(key)
	return value
}

type avProduct struct{ Name, Version string }

func addSystemInventory(out map[string]interface{}) {
	if admins, ok := administratorInventory(); ok {
		out["administrators"] = admins
	}
	if release := inventoryString(`SOFTWARE\Microsoft\Windows NT\CurrentVersion`, "DisplayVersion"); release != "" {
		out["release"] = release
	}
	var plans []struct{ ElementName string }
	if wmi.Query("SELECT ElementName FROM Win32_PowerPlan WHERE IsActive=TRUE", &plans, ".", `root\CIMV2\power`) == nil && len(plans) > 0 {
		out["power_plan"] = plans[0].ElementName
	}
	var activation []struct{ LicenseStatus uint32 }
	if wmi.Query("SELECT LicenseStatus FROM SoftwareLicensingProduct WHERE ApplicationID='55c92734-d682-4d71-983e-d6ec3f16059f' AND PartialProductKey IS NOT NULL", &activation) == nil {
		for _, s := range activation {
			out["license"] = s.LicenseStatus
			if s.LicenseStatus == 1 {
				break
			}
		}
	}
	var av []struct{ DisplayName string }
	var defender []struct {
		AMProductVersion string
		AntivirusEnabled bool
	}
	products := []avProduct{}
	if wmi.Query("SELECT DisplayName FROM AntiVirusProduct", &av, ".", `root\SecurityCenter2`) == nil {
		for _, p := range av {
			products = append(products, avProduct{p.DisplayName, ""})
		}
	}
	if wmi.Query("SELECT AMProductVersion,AntivirusEnabled FROM MSFT_MpComputerStatus", &defender, ".", `root\Microsoft\Windows\Defender`) == nil && len(defender) > 0 && defender[0].AntivirusEnabled {
		found := false
		for i, p := range products {
			if strings.Contains(strings.ToLower(p.Name), "defender") {
				products[i].Version = defender[0].AMProductVersion
				found = true
			}
		}
		if !found {
			products = append(products, avProduct{"Microsoft Defender", defender[0].AMProductVersion})
		}
	}
	// Security Center may not be available on Windows Server.
	for _, base := range []string{`SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`, `SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall`} {
		list, err := registry.OpenKey(registry.LOCAL_MACHINE, base, registry.ENUMERATE_SUB_KEYS|registry.WOW64_64KEY)
		if err != nil {
			continue
		}
		names, _ := list.ReadSubKeyNames(-1)
		list.Close()
		for _, key := range names {
			path := base + "\\" + key
			name := inventoryString(path, "DisplayName")
			if name == "" {
				continue
			}
			found := false
			for i, p := range products {
				if strings.EqualFold(name, p.Name) {
					found = true
					if products[i].Version == "" {
						products[i].Version = inventoryString(path, "DisplayVersion")
					}
				}
			}
			if !found && (strings.Contains(strings.ToLower(name), "cylance protect") || strings.Contains(strings.ToLower(name), "cylanceprotect") || strings.Contains(strings.ToLower(name), "aurora endpoint protect")) {
				products = append(products, avProduct{name, inventoryString(path, "DisplayVersion")})
			}
		}
	}
	if len(products) > 0 {
		out["antivirus"] = products
	}
}
