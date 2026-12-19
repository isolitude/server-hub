package common

import "testing"

func TestCompareSemver(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"v0.1.0", "0.1.0", 0},
		{"v0.1.0", "v0.2.0", -1},
		{"v0.10.0", "v0.2.0", 1},
		{"1.0.0", "0.99.99", 1},
		{"v1.2.3", "v1.2.4", -1},
	}
	for _, tc := range cases {
		got, err := CompareSemver(tc.a, tc.b)
		if err != nil {
			t.Fatalf("CompareSemver(%q, %q) error: %v", tc.a, tc.b, err)
		}
		if got != tc.want {
			t.Fatalf("CompareSemver(%q, %q) = %d, want %d", tc.a, tc.b, got, tc.want)
		}
	}

	for _, bad := range []string{"", "1.2", "1.2.3.4", "v1.-2.3", "latest", "1.2.3-rc1"} {
		if _, err := ParseSemver(bad); err == nil {
			t.Fatalf("expected ParseSemver(%q) to fail", bad)
		}
	}
}
