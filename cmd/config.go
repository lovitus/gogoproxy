package cmd

import (
	"bytes"
	"fmt"
	"path/filepath"
	"strings"

	"goproxy/utils"
)

const (
	maxConfigIncludeDepth = 64
	maxConfigBytes        = 16 << 20
)

// Each file shares the expansion budget, including files included repeatedly.
type configExpansion struct {
	active    map[string]bool
	args      []string
	bytesLeft int64
}

func expandConfigFileArgs(args []string) ([]string, error) {
	for _, arg := range args {
		if strings.HasPrefix(arg, "@") && len(arg) > 1 {
			e := configExpansion{active: make(map[string]bool), bytesLeft: maxConfigBytes}
			if err := e.expand(args, ""); err != nil {
				return nil, err
			}
			return e.args, nil
		}
	}
	return args, nil
}

func (e *configExpansion) expand(args []string, baseDir string) error {
	for _, arg := range args {
		if !strings.HasPrefix(arg, "@") || len(arg) == 1 {
			if len(e.args) >= utils.MaxConfigArguments {
				return fmt.Errorf("expanded config exceeds %d arguments", utils.MaxConfigArguments)
			}
			e.args = append(e.args, arg)
			continue
		}
		path := arg[1:]
		if baseDir != "" && !filepath.IsAbs(path) {
			path = filepath.Join(baseDir, path)
		}
		abs, err := filepath.Abs(path)
		if err != nil {
			return err
		}
		canonical, err := filepath.EvalSymlinks(abs)
		if err != nil {
			return err
		}
		if e.active[canonical] {
			return fmt.Errorf("recursive config file reference: %s", path)
		}
		if len(e.active) >= maxConfigIncludeDepth {
			return fmt.Errorf("config file include depth exceeds %d at %s", maxConfigIncludeDepth, path)
		}
		data, err := utils.ReadFileLimit(canonical, max(1, e.bytesLeft))
		if err != nil {
			return fmt.Errorf("read config file %s: %w", path, err)
		}
		if int64(len(data)) > e.bytesLeft {
			return fmt.Errorf("expanded configuration exceeds %d bytes", maxConfigBytes)
		}
		e.bytesLeft -= int64(len(data))
		parts, err := utils.ParseConfigArgs(bytes.NewReader(data))
		if err != nil {
			return fmt.Errorf("parse config file %s: %w", path, err)
		}
		e.active[canonical] = true
		err = e.expand(parts, filepath.Dir(abs))
		delete(e.active, canonical)
		if err != nil {
			return err
		}
	}
	return nil
}
