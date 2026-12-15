package router

import "testing"

func TestClassify(t *testing.T) {
	cases := []struct {
		input string
		want  RouteKind
	}{
		{"ls -la", RouteShell},
		{"cd /tmp", RouteShell},
		{"!rm -rf ./tmp", RouteShell},
		{"?list files over 10MB", RouteAI},
		{"find all containers using over 1GB of RAM and stop them", RouteAI},
		{"find . -name '*.go'", RouteShell},
		{"show me which port is using 8080", RouteAI},
		{":ro", RouteBuiltin},
		{":help", RouteBuiltin},
	}

	for _, tc := range cases {
		got := Classify(tc.input)
		if got.Kind != tc.want {
			t.Errorf("Classify(%q) = %s, want %s", tc.input, got.Kind, tc.want)
		}
	}
}
