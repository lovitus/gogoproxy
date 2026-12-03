package utils

import (
	"bufio"
	"fmt"
	"io"
	"strings"
)

const MaxConfigArguments = 65536

// ParseConfigArgs parses command lines in an @file. A # between fields
// starts a comment; fragments belonging to an argument are kept verbatim.
func ParseConfigArgs(r io.Reader) ([]string, error) {
	if r == nil {
		return nil, fmt.Errorf("nil config reader")
	}
	var result []string
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 64<<10), 1<<20)
	lineNo := 0
	for scanner.Scan() {
		lineNo++
		line := scanner.Text()
		if lineNo == 1 {
			line = strings.TrimPrefix(line, "\ufeff")
		}
		parts, err := splitShellFields(line)
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", lineNo, err)
		}
		if len(parts) > MaxConfigArguments-len(result) {
			return nil, fmt.Errorf("config exceeds %d arguments", MaxConfigArguments)
		}
		result = append(result, parts...)
	}
	return result, scanner.Err()
}

func splitShellFields(line string) ([]string, error) {
	var out []string
	var b strings.Builder
	var quote byte
	inField := false
	for i := 0; i < len(line); i++ {
		c := line[i]
		if c == '\\' && quote != '\'' && i+1 < len(line) {
			next := line[i+1]
			// Preserve the leading pair on a UNC path, including @\\host and
			// --flag=\\host. Backslashes before ordinary path bytes are literal.
			if next == '\\' && (b.Len() == 0 || b.String() == "@" || strings.HasSuffix(b.String(), "=")) {
				b.WriteString(`\\`)
				i++
				inField = true
				continue
			}
			if strings.IndexByte("\\\"'# \t", next) >= 0 {
				b.WriteByte(next)
				i++
				inField = true
				continue
			}
		}
		if quote != 0 {
			if c == quote {
				quote = 0
			} else {
				b.WriteByte(c)
			}
			inField = true
			continue
		}
		switch {
		case c == '#' && !inField:
			return out, nil
		case c == '\'' || c == '"':
			quote = c
			inField = true
		case c == ' ' || c == '\t' || c == '\r':
			if inField {
				out = append(out, b.String())
				b.Reset()
				inField = false
			}
		default:
			b.WriteByte(c)
			inField = true
		}
	}
	if quote != 0 {
		return nil, fmt.Errorf("unterminated quote")
	}
	if inField {
		out = append(out, b.String())
	}
	return out, nil
}
