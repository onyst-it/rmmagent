/*
Copyright 2023 AmidaWare Inc.

Licensed under the Tactical RMM License Version 1.0 (the “License”).
You may only use the Licensed Software in accordance with the License.
A copy of the License is available at:

https://license.tacticalrmm.com

*/

package agent

import (
	"os"
	"os/exec"
	"path/filepath"

	rmm "github.com/amidaware/rmmagent/shared"
)

func (a *Agent) reportChocolateyStatus() {
	info, err := os.Stat(chocolateyExecutable())
	if err != nil && !os.IsNotExist(err) {
		a.Logger.Warnf("Check Chocolatey installation: %v", err)
		return
	}
	result := rmm.ChocoInstalled{AgentID: a.AgentID, Installed: err == nil && info.Mode().IsRegular()}
	r, err := a.rClient.R().SetBody(result).Post("/api/v3/choco/")
	if err != nil {
		a.Logger.Warnf("Report Chocolatey installation: %v", err)
	} else if r.IsError() {
		a.Logger.Warnf("Report Chocolatey installation: HTTP %d", r.StatusCode())
	}
}

func chocolateyExecutable() string {
	if exe, err := exec.LookPath("choco.exe"); err == nil && exe != "" {
		return exe
	}
	return filepath.Join(os.Getenv("PROGRAMDATA"), `chocolatey\bin\choco.exe`)
}

func (a *Agent) InstallWithChoco(name string) (string, error) {
	out, err := CMD(chocolateyExecutable(), []string{"install", name, "--yes", "--force", "--force-dependencies", "--no-progress"}, 1200, false)
	if err != nil {
		a.Logger.Errorln(err)
		return err.Error(), err
	}
	if out[1] != "" {
		return out[1], nil
	}
	return out[0], nil
}
