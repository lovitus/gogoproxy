package cmd

import (
	"debug/elf"
	"debug/macho"
	"debug/pe"
	"errors"
	"fmt"
	"os"
	"runtime"
)

func validateExecutableFormat(path, goos string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return err
	}
	size := uint64(info.Size())
	self, err := os.Executable()
	if err != nil {
		return err
	}
	switch goos {
	case "darwin":
		cpu := map[string]macho.Cpu{"amd64": macho.CpuAmd64, "arm64": macho.CpuArm64}[runtime.GOARCH]
		fat, err := macho.NewFatFile(f)
		if err == nil {
			for _, a := range fat.Arches {
				if a.Cpu == cpu && uint64(a.Offset)+uint64(a.Size) <= size && validMachOImage(a.File, cpu, uint64(a.Size)) {
					return nil
				}
			}
		} else if errors.Is(err, macho.ErrNotFat) {
			m, err := macho.NewFile(f)
			if err != nil {
				return fmt.Errorf("parse Mach-O update: %w", err)
			}
			if validMachOImage(m, cpu, size) {
				return nil
			}
		} else {
			return fmt.Errorf("parse universal Mach-O update: %w", err)
		}
	case "windows":
		m, err := pe.NewFile(f)
		if err != nil {
			return fmt.Errorf("parse PE update: %w", err)
		}
		host, err := pe.Open(self)
		if err != nil {
			return err
		}
		defer host.Close()
		var entry, imageSize, headerSize uint32
		switch hdr := m.OptionalHeader.(type) {
		case *pe.OptionalHeader32:
			if _, ok := host.OptionalHeader.(*pe.OptionalHeader32); !ok {
				return errors.New("PE update has wrong optional header type")
			}
			entry, imageSize, headerSize = hdr.AddressOfEntryPoint, hdr.SizeOfImage, hdr.SizeOfHeaders
		case *pe.OptionalHeader64:
			if _, ok := host.OptionalHeader.(*pe.OptionalHeader64); !ok {
				return errors.New("PE update has wrong optional header type")
			}
			entry, imageSize, headerSize = hdr.AddressOfEntryPoint, hdr.SizeOfImage, hdr.SizeOfHeaders
		}
		if m.Machine == host.Machine && m.Characteristics&pe.IMAGE_FILE_EXECUTABLE_IMAGE != 0 && m.Characteristics&pe.IMAGE_FILE_DLL == 0 {
			if headerSize == 0 || uint64(headerSize) > size || entry < headerSize || entry >= imageSize {
				return errors.New("PE update entry point outside image")
			}
			hasEntry := false
			for _, s := range m.Sections {
				if s.Size > 0 && (s.Offset < headerSize || uint64(s.Offset)+uint64(s.Size) > size) {
					return errors.New("invalid PE update section file extent")
				}
				// File alignment can pad the on-disk section beyond VirtualSize.
				if s.Characteristics&pe.IMAGE_SCN_MEM_EXECUTE != 0 && entry >= s.VirtualAddress &&
					entry-s.VirtualAddress < min(s.Size, s.VirtualSize) {
					hasEntry = true
				}
			}
			if hasEntry {
				return nil
			}
		}
	case "linux", "android", "freebsd", "openbsd", "netbsd", "dragonfly", "solaris", "illumos":
		m, err := elf.NewFile(f)
		if err != nil {
			return fmt.Errorf("parse ELF update: %w", err)
		}
		host, err := elf.Open(self)
		if err != nil {
			return err
		}
		defer host.Close()
		if m.Machine == host.Machine && m.Class == host.Class && m.Data == host.Data && (m.Type == elf.ET_EXEC || m.Type == elf.ET_DYN) {
			hasEntry := false
			for _, p := range m.Progs {
				if p.Filesz > 0 && (p.Off > size || p.Filesz > size-p.Off) {
					return errors.New("truncated ELF update segment")
				}
				if p.Type == elf.PT_LOAD {
					if p.Filesz > p.Memsz {
						return errors.New("ELF update load segment exceeds its memory size")
					}
					if m.Entry != 0 && p.Flags&elf.PF_X != 0 && m.Entry >= p.Vaddr && m.Entry-p.Vaddr < p.Filesz {
						hasEntry = true
					}
				}
			}
			for _, s := range m.Sections {
				if s.Type != elf.SHT_NOBITS && s.FileSize > 0 && (s.Offset > size || s.FileSize > size-s.Offset) {
					return errors.New("truncated ELF update section")
				}
			}
			if hasEntry {
				return nil
			}
		}
	default:
		return fmt.Errorf("cannot validate updates for %s", goos)
	}
	return fmt.Errorf("update has no usable executable image for %s/%s", goos, runtime.GOARCH)
}

func validMachOImage(m *macho.File, cpu macho.Cpu, length uint64) bool {
	if m.Type != macho.TypeExec || m.Cpu != cpu || m.Magic != macho.Magic64 {
		return false
	}
	text := m.Segment("__TEXT")
	if text == nil || text.Prot&4 == 0 || text.Filesz == 0 || text.Filesz > text.Memsz ||
		text.Offset > length || text.Filesz > length-text.Offset {
		return false
	}
	var entry uint64 // file offset relative to this architecture slice
	found := false
	for _, load := range m.Loads {
		if s, ok := load.(*macho.Segment); ok && s.Filesz != 0 && (s.Offset > length || s.Filesz > length-s.Offset) {
			return false
		}
		raw := load.Raw()
		switch macho.LoadCmd(m.ByteOrder.Uint32(raw[:4])) {
		case 0x80000028: // LC_MAIN, entryoff is a file offset
			if found || len(raw) != 24 {
				return false
			}
			entry, found = m.ByteOrder.Uint64(raw[8:16]), true
		case macho.LoadCmdUnixThread:
			pc, ok := machOThreadPC(m, raw[8:])
			if found || !ok || pc < text.Addr || pc-text.Addr >= text.Filesz {
				return false
			}
			entry, found = text.Offset+(pc-text.Addr), true
		}
	}
	if !found || entry < text.Offset || entry-text.Offset >= text.Filesz {
		return false
	}
	for _, s := range m.Sections {
		const instructions = 0x80000000 | 0x400 // S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS
		offset := uint64(s.Offset)
		if s.Seg != text.Name || (s.Name != "__text" && s.Flags&instructions == 0) || offset < text.Offset || s.Addr < text.Addr {
			continue
		}
		delta := offset - text.Offset
		if delta == s.Addr-text.Addr && delta <= text.Filesz && s.Size <= text.Filesz-delta &&
			entry >= offset && entry-offset < s.Size {
			return true
		}
	}
	return false
}

func machOThreadPC(m *macho.File, state []byte) (uint64, bool) {
	// Each thread flavor is followed by a count of 32-bit words. Go's
	// internal amd64 linker uses x86_THREAD_STATE64 instead of LC_MAIN.
	var pc uint64
	found := false
	for len(state) >= 8 {
		flavor, size := m.ByteOrder.Uint32(state), uint64(m.ByteOrder.Uint32(state[4:]))*4
		state = state[8:]
		if size > uint64(len(state)) {
			return 0, false
		}
		switch {
		case m.Cpu == macho.CpuAmd64 && flavor == 4:
			if found || size != 42*4 {
				return 0, false
			}
			pc, found = m.ByteOrder.Uint64(state[16*8:]), true
		case m.Cpu == macho.CpuArm64 && flavor == 6:
			if found || size != 68*4 {
				return 0, false
			}
			pc, found = m.ByteOrder.Uint64(state[32*8:]), true
		}
		state = state[size:]
	}
	return pc, found && len(state) == 0
}
