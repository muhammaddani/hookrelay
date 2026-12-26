package main

import "testing"

func TestResolveAdminToken(t *testing.T) {
	const good = "0123456789abcdef"
	for _, tc := range []struct {
		listen, configured       string
		wantGenerated, wantError bool
	}{
		{"127.0.0.1:8090", good, false, false},
		{"0.0.0.0:8090", good, false, false},
		{"127.0.0.1:8090", "", true, false},
		{"localhost:8090", "", true, false},
		{"[::1]:8090", "", true, false},
		{"0.0.0.0:8090", "", false, true},
		{":8090", "", false, true},
		{"192.168.1.5:8090", "", false, true},
		{"0.0.0.0:8090", "   ", false, true},
		{"127.0.0.1:8090", "short", false, true},
	} {
		token, generated, err := resolveAdminToken(tc.listen, tc.configured)
		if (err != nil) != tc.wantError || generated != tc.wantGenerated {
			t.Errorf("%q, %q: generated=%v err=%v", tc.listen, tc.configured, generated, err)
		}
		if err == nil && len(token) < minAdminTokenBytes {
			t.Errorf("%q, %q: weak token", tc.listen, tc.configured)
		}
		if tc.configured == good && token != good {
			t.Errorf("%q: configured token not used", tc.listen)
		}
	}
}
