package common

import (
	"fmt"
	"strconv"
	"strings"
)

// Semver holds a strict numeric MAJOR.MINOR.PATCH version.
type Semver struct {
	Major int
	Minor int
	Patch int
}

// ParseSemver parses strings of the form "v?MAJOR.MINOR.PATCH".
func ParseSemver(raw string) (Semver, error) {
	s := strings.TrimSpace(raw)
	s = strings.TrimPrefix(s, "v")
	parts := strings.Split(s, ".")
	if len(parts) != 3 {
		return Semver{}, fmt.Errorf("invalid semver %q", raw)
	}
	nums := make([]int, 3)
	for i, p := range parts {
		if p == "" {
			return Semver{}, fmt.Errorf("invalid semver %q", raw)
		}
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 {
			return Semver{}, fmt.Errorf("invalid semver %q", raw)
		}
		nums[i] = n
	}
	return Semver{Major: nums[0], Minor: nums[1], Patch: nums[2]}, nil
}

// CompareSemver returns -1 if a < b, 0 if a == b, and +1 if a > b.
func CompareSemver(a, b string) (int, error) {
	va, err := ParseSemver(a)
	if err != nil {
		return 0, err
	}
	vb, err := ParseSemver(b)
	if err != nil {
		return 0, err
	}
	if va.Major != vb.Major {
		if va.Major < vb.Major {
			return -1, nil
		}
		return 1, nil
	}
	if va.Minor != vb.Minor {
		if va.Minor < vb.Minor {
			return -1, nil
		}
		return 1, nil
	}
	if va.Patch != vb.Patch {
		if va.Patch < vb.Patch {
			return -1, nil
		}
		return 1, nil
	}
	return 0, nil
}
