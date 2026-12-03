package cmd

import (
	"bufio"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

var readmeCommand = regexp.MustCompile(`(?:^|[ $` + "`" + `])proxy(?:\.exe)?\s+([a-z][a-z0-9]*)\b`)
var readmeFlag = regexp.MustCompile(`(?:^|\s)(--[a-zA-Z][a-zA-Z0-9-]*|-[a-zA-Z0-9])(?:=|\s|$)`)

func TestChineseReadmeExamplesUseRegisteredFlags(t *testing.T) {
	path := filepath.Join("..", "readme-original-project-cn.md")
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	lineNo := 0
	checked := 0
	for scanner.Scan() {
		lineNo++
		line := strings.TrimSpace(scanner.Text())
		matches := readmeCommand.FindAllStringSubmatchIndex(line, -1)
		if len(matches) == 0 {
			continue
		}
		for i, match := range matches {
			name := line[match[2]:match[3]]
			if name == "help" {
				continue
			}
			command, _, err := rootCmd.Find([]string{name})
			if err != nil || command == rootCmd {
				t.Errorf("README:%d references unknown command %q", lineNo, name)
				continue
			}
			checked++
			end := len(line)
			if i+1 < len(matches) {
				end = matches[i+1][0]
			}
			commandLine := line[match[0]:end]
			for _, flagMatch := range readmeFlag.FindAllStringSubmatch(commandLine, -1) {
				flag := flagMatch[1]
				if strings.HasPrefix(flag, "--") {
					if command.Flags().Lookup(strings.TrimPrefix(flag, "--")) == nil {
						t.Errorf("README:%d command %s uses unregistered flag %s", lineNo, name, flag)
					}
					continue
				}
				if command.Flags().ShorthandLookup(strings.TrimPrefix(flag, "-")) == nil {
					t.Errorf("README:%d command %s uses unregistered shorthand %s", lineNo, name, flag)
				}
			}
		}
	}
	if err := scanner.Err(); err != nil {
		t.Fatal(err)
	}
	if checked < 50 {
		t.Fatalf("only checked %d README command examples", checked)
	}
}
