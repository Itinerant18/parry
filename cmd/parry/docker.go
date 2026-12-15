package main

import (
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

// The v0.1 Docker preview uses a single stable stats format. Never turn
// free-form output, container names, or model guesses into shell arguments.
const dockerStats = "docker stats --no-stream --format '{{.ID}} {{.Name}} {{.MemUsage}}'"

var (
	memoryLimit = regexp.MustCompile(`(?i)\b(?:over|above|more than|greater than)\s+([0-9]+(?:\.[0-9]+)?)\s*([kmgt]?i?b)\b`)
	memoryUsage = regexp.MustCompile(`(?i)^([0-9]+(?:\.[0-9]+)?)([kmgt]?i?b)$`)
	containerID = regexp.MustCompile(`^[0-9a-f]{12}(?:[0-9a-f]{52})?$`)
)

func memoryBytes(match []string) (float64, error) {
	if len(match) != 3 {
		return 0, errors.New("unrecognized memory value")
	}
	value, err := strconv.ParseFloat(match[1], 64)
	if err != nil {
		return 0, err
	}
	switch strings.ToLower(match[2]) {
	case "b":
		return value, nil
	case "kb":
		return value * 1e3, nil
	case "mb":
		return value * 1e6, nil
	case "gb":
		return value * 1e9, nil
	case "tb":
		return value * 1e12, nil
	case "kib":
		return value * (1 << 10), nil
	case "mib":
		return value * (1 << 20), nil
	case "gib":
		return value * (1 << 30), nil
	case "tib":
		return value * (1 << 40), nil
	}
	return 0, errors.New("unrecognized memory unit")
}

func dockerTargets(intent, rows string) (string, error) {
	limits := memoryLimit.FindAllStringSubmatch(intent, 2)
	if len(limits) != 1 {
		return "", errors.New("expected one explicit upper memory threshold")
	}
	limit, err := memoryBytes(limits[0])
	if err != nil {
		return "", err
	}
	// A full tail could hide earlier rows. Never propose a partial set.
	if len(rows) >= 16*1024 {
		return "", errors.New("container list may be truncated")
	}
	var ids []string
	for _, line := range strings.Split(strings.TrimSpace(rows), "\n") {
		fields := strings.Fields(line)
		if len(fields) != 5 || !containerID.MatchString(fields[0]) || fields[3] != "/" {
			return "", errors.New("invalid Docker stats row")
		}
		used, err := memoryBytes(memoryUsage.FindStringSubmatch(fields[2]))
		if err != nil {
			return "", err
		}
		if used > limit {
			id, err := syntax.Quote(fields[0], syntax.LangBash)
			if err != nil {
				return "", err
			}
			ids = append(ids, id)
		}
	}
	if len(ids) == 0 {
		return "", errors.New("no containers exceed the requested memory threshold")
	}
	fmt.Printf("Matched %d container(s). Only the memory filter applies (%s). Review the IDs below.\n", len(ids), limits[0][0])
	return strings.Join(ids, " "), nil
}
