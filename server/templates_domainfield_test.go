package server

import (
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

// The login page shows the "Domain" field only when the connector asks for
// it, and keeps what the user typed after a failed attempt.
func TestPasswordTemplateDomainField(t *testing.T) {
	static, theme, robots, tmpls, err := loadWebConfig(webConfig{webFS: os.DirFS("../web"), issuerURL: "http://127.0.0.1:5556/dex"})
	if err != nil {
		t.Fatalf("load templates: %v", err)
	}
	if static == nil || theme == nil || robots == nil {
		t.Fatal("loadWebConfig returned a nil handler")
	}
	render := func(f passwordDomainField) string {
		r := httptest.NewRequest("GET", "/dex/auth/keystone/login", nil)
		w := httptest.NewRecorder()
		if err := tmpls.password(r, w, "/post", "priya", "Username", f.Last != "", false, "", f); err != nil {
			t.Fatalf("render: %v", err)
		}
		return w.Body.String()
	}

	if body := render(passwordDomainField{}); strings.Contains(body, `name="domain"`) {
		t.Fatal("domain field shown although the connector did not ask for it")
	}
	body := render(passwordDomainField{Show: true, Last: "cust-a"})
	if !strings.Contains(body, `name="domain"`) {
		t.Fatal("domain field missing")
	}
	if !strings.Contains(body, `value="cust-a"`) {
		t.Fatal("domain typed last time was not kept")
	}
}
