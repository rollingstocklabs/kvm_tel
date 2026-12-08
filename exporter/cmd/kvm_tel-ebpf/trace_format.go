package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
)

var fieldLine = regexp.MustCompile(`^\s*field:(.+);\s*offset:([0-9]+);\s*size:([0-9]+);\s*signed:([01]);\s*$`)

// traceOffsets checks the running kernel's tracepoint format rather than assuming
// a private structure layout. Reject ambiguous or incompatible descriptions.
func traceOffsets(r io.Reader) (int16, int16, error) {
	offsets := map[string]int16{}
	scanner := bufio.NewScanner(r)
	for scanner.Scan() {
		match := fieldLine.FindStringSubmatch(scanner.Text())
		if match == nil {
			continue
		}
		fields := strings.Fields(match[1])
		if len(fields) == 0 {
			continue
		}
		name := fields[len(fields)-1]
		if name != "exit_reason" && name != "isa" {
			continue
		}
		if _, found := offsets[name]; found {
			return 0, 0, fmt.Errorf("duplicate %s", name)
		}
		offset, err := strconv.Atoi(match[2])
		if err != nil || offset < 0 || offset > 32760 || offset%4 != 0 || match[3] != "4" || match[4] != "0" {
			return 0, 0, fmt.Errorf("unsupported %s field", name)
		}
		offsets[name] = int16(offset)
	}
	if err := scanner.Err(); err != nil {
		return 0, 0, err
	}
	reason, okReason := offsets["exit_reason"]
	isa, okISA := offsets["isa"]
	if !okReason || !okISA || reason == isa {
		return 0, 0, errors.New("missing or overlapping KVM exit fields")
	}
	return reason, isa, nil
}
