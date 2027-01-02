// Command check-windows validates release metadata without executing the binary.
package main

import (
	"bytes"
	"debug/pe"
	"encoding/binary"
	"encoding/xml"
	"fmt"
	"os"
	"strconv"
	"strings"
	"unicode/utf16"
)

const maxResources = 16 << 20

func main() {
	if len(os.Args) != 3 {
		fmt.Fprintln(os.Stderr, "Usage: check-windows <exe> <X.Y.Z.N>")
		os.Exit(2)
	}
	if err := validate(os.Args[1], os.Args[2]); err != nil {
		fmt.Fprintln(os.Stderr, "Windows version validation failed:", err)
		os.Exit(1)
	}
	fmt.Println("Verified Windows numeric, string and manifest versions:", os.Args[2])
}

func validate(path, expected string) error {
	parts := strings.Split(expected, ".")
	if len(parts) != 4 {
		return fmt.Errorf("expected version must have four numeric components")
	}
	for _, part := range parts {
		n, err := strconv.ParseUint(part, 10, 16)
		if err != nil || strconv.FormatUint(n, 10) != part {
			return fmt.Errorf("invalid expected version %q", expected)
		}
	}
	f, err := pe.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	var directory pe.DataDirectory
	switch h := f.OptionalHeader.(type) {
	case *pe.OptionalHeader64:
		if h.NumberOfRvaAndSizes < 3 {
			return fmt.Errorf("missing resource directory")
		}
		directory = h.DataDirectory[2]
	case *pe.OptionalHeader32:
		if h.NumberOfRvaAndSizes < 3 {
			return fmt.Errorf("missing resource directory")
		}
		directory = h.DataDirectory[2]
	default:
		return fmt.Errorf("missing PE optional header")
	}
	if directory.VirtualAddress == 0 || directory.Size < 16 || directory.Size > maxResources {
		return fmt.Errorf("invalid resource directory size or address")
	}
	for _, section := range f.Sections {
		if directory.VirtualAddress < section.VirtualAddress {
			continue
		}
		offset := uint64(directory.VirtualAddress) - uint64(section.VirtualAddress)
		if offset+uint64(directory.Size) > uint64(section.Size) {
			continue
		}
		// Read only the bounded directory, rather than trusting a section's size.
		data := make([]byte, int(directory.Size))
		if _, err := section.ReadAt(data, int64(offset)); err != nil {
			return fmt.Errorf("truncated resources: %w", err)
		}
		return checkResources(data, directory.VirtualAddress, expected)
	}
	return fmt.Errorf("resource directory is outside section data")
}

func checkResources(data []byte, rva uint32, expected string) error {
	for _, kind := range []uint32{16, 24} { // RT_VERSION and RT_MANIFEST
		leaves, err := resourceLeaves(data, rva, kind)
		if err != nil {
			return err
		}
		if len(leaves) == 0 {
			return fmt.Errorf("missing resource type %d", kind)
		}
		for _, leaf := range leaves {
			if kind == 16 {
				err = checkVersion(leaf, expected)
			} else {
				err = checkManifest(leaf, expected)
			}
			if err != nil {
				return err
			}
		}
	}
	return nil
}

func resourceLeaves(data []byte, rva, kind uint32) ([][]byte, error) {
	var leaves [][]byte
	visits := 0
	var walk func(uint32, int) error
	walk = func(offset uint32, depth int) error {
		visits++
		if visits > 4096 || depth > 2 || uint64(offset)+16 > uint64(len(data)) {
			return fmt.Errorf("invalid resource directory tree")
		}
		base := int(offset)
		count := int(binary.LittleEndian.Uint16(data[base+12:])) + int(binary.LittleEndian.Uint16(data[base+14:]))
		if uint64(offset)+16+uint64(count)*8 > uint64(len(data)) {
			return fmt.Errorf("truncated resource table")
		}
		for i := 0; i < count; i++ {
			entry := data[base+16+i*8:]
			name := binary.LittleEndian.Uint32(entry)
			child := binary.LittleEndian.Uint32(entry[4:])
			if depth == 0 && name != kind {
				continue
			}
			if depth < 2 {
				if child&0x80000000 == 0 {
					return fmt.Errorf("resource directory expected")
				}
				if err := walk(child&0x7fffffff, depth+1); err != nil {
					return err
				}
				continue
			}
			if child&0x80000000 != 0 || uint64(child)+16 > uint64(len(data)) {
				return fmt.Errorf("invalid resource data entry")
			}
			item := data[int(child):]
			address := binary.LittleEndian.Uint32(item)
			size := binary.LittleEndian.Uint32(item[4:])
			if address < rva || size == 0 || uint64(address)-uint64(rva)+uint64(size) > uint64(len(data)) {
				return fmt.Errorf("resource payload is outside directory")
			}
			start := int(uint64(address) - uint64(rva))
			leaves = append(leaves, data[start:start+int(size)])
		}
		return nil
	}
	err := walk(0, 0)
	return leaves, err
}

type versionBlock struct {
	key      string
	typ      uint16
	value    []byte
	children []versionBlock
}

func align(n int) int { return (n + 3) &^ 3 }

func readBlock(data []byte, start, limit, depth int) (versionBlock, int, error) {
	var block versionBlock
	if depth > 8 || start < 0 || start+6 > limit || limit > len(data) {
		return block, 0, fmt.Errorf("invalid version block")
	}
	end := start + int(binary.LittleEndian.Uint16(data[start:]))
	valueLength := int(binary.LittleEndian.Uint16(data[start+2:]))
	block.typ = binary.LittleEndian.Uint16(data[start+4:])
	if end <= start+6 || end > limit || block.typ > 1 {
		return block, 0, fmt.Errorf("invalid version block size or type")
	}
	pos := start + 6
	var key []uint16
	for {
		if pos+2 > end {
			return block, 0, fmt.Errorf("unterminated version key")
		}
		char := binary.LittleEndian.Uint16(data[pos:])
		pos += 2
		if char == 0 {
			break
		}
		key = append(key, char)
	}
	block.key = string(utf16.Decode(key))
	pos = align(pos)
	if block.typ == 1 {
		valueLength *= 2
	}
	if pos+valueLength > end {
		return block, 0, fmt.Errorf("truncated version value")
	}
	block.value = data[pos : pos+valueLength]
	pos = align(pos + valueLength)
	for pos < end {
		child, childEnd, err := readBlock(data, pos, end, depth+1)
		if err != nil {
			return block, 0, err
		}
		block.children = append(block.children, child)
		pos = align(childEnd)
	}
	return block, end, nil
}

func checkVersion(data []byte, expected string) error {
	block, end, err := readBlock(data, 0, len(data), 0)
	if err != nil {
		return err
	}
	if end != len(data) || block.key != "VS_VERSION_INFO" || block.typ != 0 || len(block.value) != 52 || binary.LittleEndian.Uint32(block.value) != 0xfeef04bd {
		return fmt.Errorf("invalid VS_VERSION_INFO")
	}
	for _, offset := range []int{8, 16} {
		ms := binary.LittleEndian.Uint32(block.value[offset:])
		ls := binary.LittleEndian.Uint32(block.value[offset+4:])
		got := fmt.Sprintf("%d.%d.%d.%d", ms>>16, ms&65535, ls>>16, ls&65535)
		if got != expected {
			return fmt.Errorf("Windows numeric version %s does not match %s", got, expected)
		}
	}
	fields := map[string]int{"FileVersion": 0, "ProductVersion": 0}
	for _, child := range block.children {
		if child.key != "StringFileInfo" {
			continue
		}
		for _, table := range child.children {
			for _, field := range table.children {
				if _, required := fields[field.key]; !required {
					continue
				}
				if field.typ != 1 || len(field.value)%2 != 0 {
					return fmt.Errorf("invalid version string %s", field.key)
				}
				words := make([]uint16, len(field.value)/2)
				for i := range words {
					words[i] = binary.LittleEndian.Uint16(field.value[i*2:])
				}
				if len(words) == 0 || words[len(words)-1] != 0 || string(utf16.Decode(words[:len(words)-1])) != expected {
					return fmt.Errorf("Windows string %s does not match %s", field.key, expected)
				}
				fields[field.key]++
			}
		}
	}
	if fields["FileVersion"] == 0 || fields["ProductVersion"] == 0 {
		return fmt.Errorf("missing Windows version strings")
	}
	return nil
}

func checkManifest(data []byte, expected string) error {
	var manifest struct {
		XMLName  xml.Name `xml:"assembly"`
		Identity []struct {
			Version string `xml:"version,attr"`
		} `xml:"assemblyIdentity"`
	}
	if err := xml.Unmarshal(bytes.TrimPrefix(data, []byte{0xef, 0xbb, 0xbf}), &manifest); err != nil {
		return fmt.Errorf("invalid Windows manifest: %w", err)
	}
	if len(manifest.Identity) != 1 || manifest.Identity[0].Version != expected {
		return fmt.Errorf("Windows manifest version does not match %s", expected)
	}
	return nil
}
