package main

import (
	"encoding/json"
	"encoding/xml"
	"fmt"
	"os"
	"strconv"
	"strings"
	"testing"
)

func TestReleaseVersionMetadata(t *testing.T) {
	parts := strings.Split(version, ".")
	if len(parts) != 4 {
		t.Fatalf("ONYST version must have four numeric fields: %q", version)
	}
	for _, part := range parts {
		number, err := strconv.ParseUint(part, 10, 16)
		if err != nil || strconv.FormatUint(number, 10) != part {
			t.Fatalf("invalid Windows version field %q", part)
		}
	}

	type numericVersion struct {
		Major, Minor, Patch, Build uint16
	}
	readFile := func(path string) []byte {
		t.Helper()
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	var resource struct {
		FixedFileInfo  struct{ FileVersion, ProductVersion numericVersion }
		StringFileInfo struct{ FileVersion, ProductVersion string }
	}
	if err := json.Unmarshal(readFile("versioninfo.json"), &resource); err != nil {
		t.Fatal(err)
	}
	for _, fields := range []numericVersion{
		resource.FixedFileInfo.FileVersion,
		resource.FixedFileInfo.ProductVersion,
	} {
		if got := fmt.Sprintf("%d.%d.%d.%d", fields.Major, fields.Minor, fields.Patch, fields.Build); got != version {
			t.Errorf("Windows numeric resource has version %s, want %s", got, version)
		}
	}
	if resource.StringFileInfo.FileVersion != "v"+version || resource.StringFileInfo.ProductVersion != "v"+version {
		t.Errorf("Windows string resource must match v%s", version)
	}

	var manifest struct {
		Identity struct {
			Version string `xml:"version,attr"`
		} `xml:"assemblyIdentity"`
	}
	if err := xml.Unmarshal(readFile("build/rmm.exe.manifest"), &manifest); err != nil {
		t.Fatal(err)
	}
	if manifest.Identity.Version != version {
		t.Errorf("Windows manifest has version %s, want %s", manifest.Identity.Version, version)
	}

	setup := string(readFile("build/setup.iss"))
	if !strings.Contains(setup, `#define MyAppVersion "`+version+`"`) ||
		!strings.Contains(setup, "VersionInfoVersion={#MyAppVersion}") {
		t.Errorf("Windows setup version must use %s for both installer fields", version)
	}
}
