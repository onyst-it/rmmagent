package main

import (
	"bytes"
	"debug/pe"
	"encoding/binary"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"unicode/utf16"
)

const testVersion = "2.12.0.17"

func wide(s string) []byte {
	words := append(utf16.Encode([]rune(s)), 0)
	data := make([]byte, len(words)*2)
	for i, word := range words {
		binary.LittleEndian.PutUint16(data[i*2:], word)
	}
	return data
}

func block(key string, typ uint16, value []byte, children ...[]byte) []byte {
	data := append(make([]byte, 6), wide(key)...)
	data = append(data, make([]byte, align(len(data))-len(data))...)
	data = append(data, value...)
	for _, child := range children {
		data = append(data, make([]byte, align(len(data))-len(data))...)
		data = append(data, child...)
	}
	binary.LittleEndian.PutUint16(data, uint16(len(data)))
	length := len(value)
	if typ == 1 {
		length /= 2
	}
	binary.LittleEndian.PutUint16(data[2:], uint16(length))
	binary.LittleEndian.PutUint16(data[4:], typ)
	return data
}

func versionResource(numericFile, numericProduct, stringFile, stringProduct string) []byte {
	fixed := make([]byte, 52)
	binary.LittleEndian.PutUint32(fixed, 0xfeef04bd)
	binary.LittleEndian.PutUint32(fixed[4:], 0x10000)
	for i, version := range []string{numericFile, numericProduct} {
		parts := strings.Split(version, ".")
		nums := make([]uint32, 4)
		for j, part := range parts {
			n, _ := strconv.Atoi(part)
			nums[j] = uint32(n)
		}
		binary.LittleEndian.PutUint32(fixed[8+i*8:], nums[0]<<16|nums[1])
		binary.LittleEndian.PutUint32(fixed[12+i*8:], nums[2]<<16|nums[3])
	}
	var fields [][]byte
	if stringFile != "" {
		fields = append(fields, block("FileVersion", 1, wide(stringFile)))
	}
	if stringProduct != "" {
		fields = append(fields, block("ProductVersion", 1, wide(stringProduct)))
	}
	return block("VS_VERSION_INFO", 0, fixed,
		block("StringFileInfo", 1, nil, block("040904b0", 1, nil, fields...)))
}

func manifestResource(version string) []byte {
	return []byte(`<assembly xmlns="urn:schemas-microsoft-com:asm.v1"><assemblyIdentity version="` + version + `"/></assembly>`)
}

func resources(version, manifest []byte) []byte {
	data := make([]byte, 160)
	put16 := func(offset int, value uint16) { binary.LittleEndian.PutUint16(data[offset:], value) }
	put32 := func(offset int, value uint32) { binary.LittleEndian.PutUint32(data[offset:], value) }
	put16(14, 2)
	put32(16, 16)
	put32(20, 0x80000000|32)
	put32(24, 24)
	put32(28, 0x80000000|96)
	for _, layout := range [][3]int{{32, 56, 80}, {96, 120, 144}} {
		put16(layout[0]+14, 1)
		put32(layout[0]+16, 1)
		put32(layout[0]+20, 0x80000000|uint32(layout[1]))
		put16(layout[1]+14, 1)
		put32(layout[1]+16, 1033)
		put32(layout[1]+20, uint32(layout[2]))
	}
	put32(80, 0x1000+uint32(len(data)))
	put32(84, uint32(len(version)))
	data = append(data, version...)
	data = append(data, make([]byte, align(len(data))-len(data))...)
	put32(144, 0x1000+uint32(len(data)))
	put32(148, uint32(len(manifest)))
	return append(data, manifest...)
}

func writePE(t *testing.T, data []byte) string {
	t.Helper()
	buf := bytes.NewBuffer(make([]byte, 0x80))
	buf.Bytes()[0], buf.Bytes()[1] = 'M', 'Z'
	binary.LittleEndian.PutUint32(buf.Bytes()[0x3c:], 0x80)
	buf.WriteString("PE\x00\x00")
	header := pe.FileHeader{Machine: pe.IMAGE_FILE_MACHINE_AMD64, NumberOfSections: 1, SizeOfOptionalHeader: 240}
	optional := pe.OptionalHeader64{Magic: 0x20b, NumberOfRvaAndSizes: 16, SizeOfHeaders: 0x200}
	optional.DataDirectory[2] = pe.DataDirectory{VirtualAddress: 0x1000, Size: uint32(len(data))}
	section := pe.SectionHeader32{VirtualAddress: 0x1000, VirtualSize: uint32(len(data)), SizeOfRawData: uint32(len(data)), PointerToRawData: 0x200}
	copy(section.Name[:], ".rsrc")
	for _, value := range []interface{}{header, optional, section} {
		if err := binary.Write(buf, binary.LittleEndian, value); err != nil {
			t.Fatal(err)
		}
	}
	buf.Write(make([]byte, 0x200-buf.Len()))
	buf.Write(data)
	path := filepath.Join(t.TempDir(), "fixture.exe")
	if err := os.WriteFile(path, buf.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestWindowsVersionArtifact(t *testing.T) {
	good := func() []byte { return versionResource(testVersion, testVersion, testVersion, testVersion) }
	cases := []struct {
		name     string
		version  []byte
		manifest []byte
		wantErr  bool
	}{
		{"matching", good(), manifestResource(testVersion), false},
		{"numeric-file-mismatch", versionResource("2.12.0.16", testVersion, testVersion, testVersion), manifestResource(testVersion), true},
		{"numeric-product-mismatch", versionResource(testVersion, "2.12.0.16", testVersion, testVersion), manifestResource(testVersion), true},
		{"string-file-mismatch", versionResource(testVersion, testVersion, "2.12.0.16", testVersion), manifestResource(testVersion), true},
		{"string-product-mismatch", versionResource(testVersion, testVersion, testVersion, "2.12.0.16"), manifestResource(testVersion), true},
		{"missing-file-string", versionResource(testVersion, testVersion, "", testVersion), manifestResource(testVersion), true},
		{"missing-product-string", versionResource(testVersion, testVersion, testVersion, ""), manifestResource(testVersion), true},
		{"manifest-mismatch", good(), manifestResource("2.12.0.16"), true},
		{"manifest-invalid", good(), []byte("<assembly>"), true},
		{"manifest-missing-identity", good(), []byte("<assembly/>"), true},
		{"manifest-duplicate-identity", good(), []byte(`<assembly><assemblyIdentity version="2.12.0.17"/><assemblyIdentity version="2.12.0.16"/></assembly>`), true},
		{"truncated-version", good()[:12], manifestResource(testVersion), true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := validate(writePE(t, resources(tc.version, tc.manifest)), testVersion)
			if (err != nil) != tc.wantErr {
				t.Fatalf("validate() = %v, want error %v", err, tc.wantErr)
			}
		})
	}
}

func TestMalformedWindowsResources(t *testing.T) {
	good := func() []byte {
		return resources(versionResource(testVersion, testVersion, testVersion, testVersion), manifestResource(testVersion))
	}
	cases := []struct {
		name   string
		mutate func([]byte) []byte
	}{
		{"truncated-root", func(data []byte) []byte { return data[:12] }},
		{"table-count", func(data []byte) []byte { binary.LittleEndian.PutUint16(data[14:], 65535); return data }},
		{"directory-offset", func(data []byte) []byte { binary.LittleEndian.PutUint32(data[20:], 0xffffffff); return data }},
		{"directory-cycle", func(data []byte) []byte { binary.LittleEndian.PutUint32(data[52:], 0x80000000|32); return data }},
		{"leaf-offset", func(data []byte) []byte { binary.LittleEndian.PutUint32(data[76:], 0x7fffffff); return data }},
		{"payload-rva-before-section", func(data []byte) []byte { binary.LittleEndian.PutUint32(data[80:], 1); return data }},
		{"payload-rva-overflow", func(data []byte) []byte { binary.LittleEndian.PutUint32(data[80:], 0xffffffff); return data }},
		{"payload-size-overflow", func(data []byte) []byte { binary.LittleEndian.PutUint32(data[84:], 0xffffffff); return data }},
		{"missing-version", func(data []byte) []byte { binary.LittleEndian.PutUint32(data[16:], 1); return data }},
		{"missing-manifest", func(data []byte) []byte { binary.LittleEndian.PutUint32(data[24:], 1); return data }},
		{"version-block-length", func(data []byte) []byte { binary.LittleEndian.PutUint16(data[160:], 65535); return data }},
		{"version-value-length", func(data []byte) []byte { binary.LittleEndian.PutUint16(data[162:], 65535); return data }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := validate(writePE(t, tc.mutate(good())), testVersion); err == nil {
				t.Fatal("malformed artifact was accepted")
			}
		})
	}
}

func TestInvalidExpectedWindowsVersion(t *testing.T) {
	path := writePE(t, resources(versionResource(testVersion, testVersion, testVersion, testVersion), manifestResource(testVersion)))
	for _, version := range []string{"2.12.0", "2.12.0.017", "2.12.0.65536", "2.12.0.-1", "2.12.0.x"} {
		if err := validate(path, version); err == nil {
			t.Fatalf("invalid version %q was accepted", version)
		}
	}
}
