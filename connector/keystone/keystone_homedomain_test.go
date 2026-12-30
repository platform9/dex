package keystone

import (
	"net/http/httptest"
	"slices"
	"testing"

	"github.com/dexidp/dex/connector"
)

// G11: with homeDomainGroup, the token says which domain (customer) the
// user belongs to: <customerName>-u-<domainID>. Off by default.
func TestHomeDomainGroup(t *testing.T) {
	fk := newFakeKeystone(t)
	fk.domains["d-corp"] = keystoneDomain{ID: "d-corp", Name: "corp", Enabled: true}
	fk.addUser("d-corp", "priya", "pw", "u-priya", true)
	fk.userAssignments["u-priya"] = priyaAssignments
	ts := httptest.NewServer(fk)
	defer ts.Close()
	s := connector.Scopes{Groups: true, OfflineAccess: true, DomainID: "d-corp"}

	t.Run("off by default", func(t *testing.T) {
		p := newTestConn(ts)
		id, _, err := p.Login(t.Context(), s, "priya", "pw")
		if err != nil {
			t.Fatal(err)
		}
		if slices.Contains(id.Groups, "acme-u-d-corp") {
			t.Fatalf("home domain group added although not enabled: %v", id.Groups)
		}
	})

	t.Run("login and refresh", func(t *testing.T) {
		p := newTestConn(ts)
		p.HomeDomainGroup = true
		id, valid, err := p.Login(t.Context(), s, "priya", "pw")
		if err != nil || !valid {
			t.Fatalf("login: valid=%v err=%v", valid, err)
		}
		if !slices.Contains(id.Groups, "acme-u-d-corp") {
			t.Fatalf("login: expected acme-u-d-corp in %v", id.Groups)
		}
		got, err := p.Refresh(t.Context(), s, id)
		if err != nil {
			t.Fatal(err)
		}
		n := 0
		for _, g := range got.Groups {
			if g == "acme-u-d-corp" {
				n++
			}
		}
		if n != 1 {
			t.Fatalf("refresh: expected exactly one acme-u-d-corp in %v", got.Groups)
		}
	})

	t.Run("no groups scope, no label", func(t *testing.T) {
		p := newTestConn(ts)
		p.HomeDomainGroup = true
		id, _, err := p.Login(t.Context(), connector.Scopes{DomainID: "d-corp"}, "priya", "pw")
		if err != nil {
			t.Fatal(err)
		}
		if len(id.Groups) != 0 {
			t.Fatalf("expected no groups without the groups scope, got %v", id.Groups)
		}
	})
}
