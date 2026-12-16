package agent

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/kardianos/service"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

func sameUpdatePath(a, b string) bool {
	return strings.EqualFold(filepath.Clean(a), filepath.Clean(b))
}

func secureUpdateDirectory(path string) error {
	if !filepath.IsAbs(path) {
		return errors.New("agent update requires an absolute Program Files path")
	}
	if err := os.Mkdir(path, 0700); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	// Program Files supplies the inherited ACL. Reject redirected directories.
	for dir := path; dir != filepath.Dir(dir); dir = filepath.Dir(dir) {
		ptr, err := windows.UTF16PtrFromString(dir)
		if err != nil {
			return err
		}
		attrs, err := windows.GetFileAttributes(ptr)
		if err != nil {
			return err
		}
		if attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 || attrs&windows.FILE_ATTRIBUTE_DIRECTORY == 0 {
			return errors.New("agent update directory must not contain a reparse point")
		}
	}
	return nil
}

func atomicUpdateReplace(from, to string) error {
	src, err := windows.UTF16PtrFromString(from)
	if err != nil {
		return err
	}
	dst, err := windows.UTF16PtrFromString(to)
	if err != nil {
		return err
	}
	return windows.MoveFileEx(src, dst, windows.MOVEFILE_REPLACE_EXISTING|windows.MOVEFILE_WRITE_THROUGH)
}

func installUpdateBinary(from, to string) error { return copyUpdateFile(from, to, 0755) }

func applyUpdateBinaryPolicy(string) error { return nil }

func updateServiceAlreadyStopped(err error) bool {
	return errors.Is(err, windows.ERROR_SERVICE_NOT_ACTIVE)
}

func stopManagedAgent(target service.Service, name string) error {
	// SCM can report Stopped before the original image is unmapped.
	pid := activeUpdatePID(name)
	if pid == 0 {
		return target.Stop()
	}
	process, err := windows.OpenProcess(windows.SYNCHRONIZE, false, uint32(pid))
	if errors.Is(err, windows.ERROR_INVALID_PARAMETER) {
		return target.Stop()
	}
	if err != nil {
		return fmt.Errorf("open the running agent process for exit notification: %w", err)
	}
	defer windows.CloseHandle(process)
	if err := target.Stop(); err != nil && !updateServiceAlreadyStopped(err) {
		return err
	}
	status, err := windows.WaitForSingleObject(process, 30_000)
	if err != nil {
		return fmt.Errorf("wait for the agent process to exit: %w", err)
	}
	if status != windows.WAIT_OBJECT_0 {
		return errors.New("the agent process did not exit after the service stop")
	}
	return nil
}

func activeUpdatePID(name string) int {
	manager, err := mgr.Connect()
	if err != nil {
		return 0
	}
	defer manager.Disconnect()
	target, err := manager.OpenService(name)
	if err != nil {
		return 0
	}
	defer target.Close()
	status, err := target.Query()
	if err != nil || status.State != svc.Running {
		return 0
	}
	return int(status.ProcessId)
}
