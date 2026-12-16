package targets

import (
	"strings"
	"testing"
)

func TestRejectAmbiguousDockerRows(t *testing.T) {
	row := "123456abcdef api 2GiB / 8GiB"
	for _, s := range []string{row + "\n" + row, row + "\n123456abcdef" + strings.Repeat("0", 52) + " db 2GiB / 8GiB",
		strings.Replace(row, "api", "api\x1b[2J", 1), strings.Replace(row, "api", "app;run", 1),
		strings.Replace(row, "8GiB", "invalid", 1), row + "\n\n" + row} {
		if got, _, err := DockerRows("over 1GB", s); err == nil || len(got) != 0 {
			t.Errorf("accepted %q", s)
		}
	}
}
