package keystone

import (
	"log/slog"
	"strings"
	"testing"
)

// PCD v2026.8 refuses an unscoped service-account token for listing
// domains, users and role assignments (403); a system-scoped token works.
// serviceAccountScope: system asks for one. Default stays unscoped.

func TestAdminToken_SystemScopeWhenConfigured(t *testing.T) {
	var got authenticateRequestBody
	var raw string
	ts := newAuthenticateStubServerWithRawBody(t, &got, &raw)
	defer ts.Close()

	if _, err := getServiceAccountToken(t.Context(), ts.Client(), ts.URL, "svc", "pw", domainKeystone{Name: "Default"}, true); err != nil {
		t.Fatalf("getServiceAccountToken: %v", err)
	}
	if !strings.Contains(raw, `"scope":{"system":{"all":true}}`) {
		t.Fatalf("expected a system scope in the request, got %s", raw)
	}
}

func TestAdminToken_UnscopedByDefault(t *testing.T) {
	var got authenticateRequestBody
	var raw string
	ts := newAuthenticateStubServerWithRawBody(t, &got, &raw)
	defer ts.Close()

	if _, err := getAdminTokenUnscoped(t.Context(), ts.Client(), ts.URL, "svc", "pw", domainKeystone{Name: "Default"}); err != nil {
		t.Fatalf("getAdminTokenUnscoped: %v", err)
	}
	if strings.Contains(raw, `"scope"`) {
		t.Fatalf("default admin token must stay unscoped, got %s", raw)
	}
}

func TestOpen_ServiceAccountScope(t *testing.T) {
	for _, tc := range []struct {
		value   string
		system  bool
		wantErr bool
	}{
		{"", false, false},
		{"system", true, false},
		{"project", false, true},
	} {
		c := &Config{Host: "https://ks.example.com/keystone", Domain: "default", ServiceAccountScope: tc.value}
		got, err := c.Open("keystone", slog.Default())
		if tc.wantErr {
			if err == nil {
				t.Errorf("serviceAccountScope %q: expected an error", tc.value)
			}
			continue
		}
		if err != nil {
			t.Fatalf("serviceAccountScope %q: %v", tc.value, err)
		}
		if got.(*conn).SystemScope != tc.system {
			t.Errorf("serviceAccountScope %q: SystemScope = %v, want %v", tc.value, got.(*conn).SystemScope, tc.system)
		}
	}
}

func TestFederationConfig_ServiceAccountScopeValidated(t *testing.T) {
	cfg := FederationConfig{
		Host:                "https://ks.example.com/keystone",
		Domain:              "default",
		ServiceAccountScope: "bogus",
		AdminUsername:       "a",
		AdminPassword:       "b",
		CustomerName:        "c",
		ShibbolethLoginPath: "/sso/x/Shibboleth.sso/Login",
		FederationAuthPath:  "/keystone/v3/OS-FEDERATION/identity_providers/x/protocols/saml2/auth",
	}
	if _, err := NewFederationConnector(cfg, slog.Default()); err == nil {
		t.Fatal("expected an error for a bad serviceAccountScope")
	}
}
