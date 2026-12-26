package agent

import (
	"bytes"
	_ "embed"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

//go:embed powershell/ONYST.TRMM.psm1
var moduleBytes []byte

const moduleVariable = "TRMMModule"
const machineEnvironment = `SYSTEM\CurrentControlSet\Control\Session Manager\Environment`

func RunAssetWrite() error {
	if !windows.GetCurrentProcessToken().IsElevated() {
		return fmt.Errorf("run as SYSTEM or an elevated administrator")
	}
	return writeAsset(NewAgentConfig(), os.Stdin, os.Stdout, fieldSources{overview: windowsReport, records: approvedScriptRecords})
}

func modulePath() (string, error) {
	root, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, 0)
	if err != nil {
		return "", err
	}
	return filepath.Join(root, "WindowsPowerShell", "Modules", "ONYST.TRMM", "ONYST.TRMM.psm1"), nil
}

func ensureModuleFile(path string) error {
	dir := filepath.Dir(path)
	for _, sub := range []string{filepath.Dir(filepath.Dir(dir)), filepath.Dir(dir), dir} {
		if err := secureUpdateDirectory(sub); err != nil {
			return err
		}
	}
	if st, err := os.Lstat(path); err == nil {
		if !st.Mode().IsRegular() || st.Size() > 1<<20 {
			return errors.New("unexpected module target")
		}
		previous, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if bytes.Equal(previous, moduleBytes) {
			return nil
		}
		if !bytes.HasPrefix(previous, []byte("# ONYST.TRMM managed module")) {
			return errors.New("refusing to replace unrelated module")
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	return writeUpdateFile(path, bytes.NewReader(moduleBytes), 0644)
}

func installPowerShellModule() error {
	path, err := modulePath()
	if err != nil {
		return err
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	expected := filepath.Join(filepath.Dir(filepath.Dir(filepath.Dir(filepath.Dir(path)))), progFilesName, winExeName)
	if !sameUpdatePath(exe, expected) {
		return errors.New("module requires the installed agent location")
	}
	key, err := registry.OpenKey(registry.LOCAL_MACHINE, machineEnvironment, registry.QUERY_VALUE|registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer key.Close()
	old, _, err := key.GetStringValue(moduleVariable)
	if err != nil && err != registry.ErrNotExist {
		return err
	}
	if old != "" && !strings.EqualFold(old, path) {
		return errors.New("TRMMModule already assigned")
	}
	if err := ensureModuleFile(path); err != nil {
		return err
	}
	if old != path {
		if err := key.SetStringValue(moduleVariable, path); err != nil {
			return err
		}
	}
	return os.Setenv(moduleVariable, path)
}

func removePowerShellModule() {
	path, err := modulePath()
	if err != nil {
		return
	}
	key, err := registry.OpenKey(registry.LOCAL_MACHINE, machineEnvironment, registry.QUERY_VALUE|registry.SET_VALUE)
	if err != nil {
		return
	}
	defer key.Close()
	if old, _, err := key.GetStringValue(moduleVariable); err == nil && strings.EqualFold(old, path) {
		_ = key.DeleteValue(moduleVariable)
	}
	if st, err := os.Lstat(path); err == nil && st.Mode().IsRegular() && st.Size() == int64(len(moduleBytes)) && secureUpdateDirectory(filepath.Dir(path)) == nil && sameContent(path, moduleBytes) {
		_ = os.Remove(path)
		_ = os.Remove(filepath.Dir(path))
	}
}
