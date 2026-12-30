package keystone

import (
	"errors"
	"log/slog"
	"net/http/httptest"
	"testing"

	"github.com/dexidp/dex/connector"
)

// G3: a "Domain" field on the web login form (showDomainField). The value
// arrives as Scopes.Domain: a domain name or ID.

func TestResolveUserDomain_FormDomain(t *testing.T) {
	fk := newFakeKeystone(t)
	fk.domains["d-corp"] = keystoneDomain{ID: "d-corp", Name: "corp", Enabled: true}
	fk.domains["d-old"] = keystoneDomain{ID: "d-old", Name: "old", Enabled: false}
	ts := httptest.NewServer(fk)
	defer ts.Close()
	adminTok := func() (string, error) { return fakeAdminToken, nil }

	tests := []struct {
		name       string
		scopes     connector.Scopes
		username   string
		wantName   string
		wantDomain string
		wantErr    error
	}{
		{"by name", connector.Scopes{Domain: "corp"}, "priya", "priya", "d-corp", nil},
		{"by ID", connector.Scopes{Domain: "d-corp"}, "priya", "priya", "d-corp", nil},
		{"email username kept whole", connector.Scopes{Domain: "corp"}, "priya@acme.com", "priya@acme.com", "d-corp", nil},
		{"domain_id scope wins", connector.Scopes{DomainID: "d-x", Domain: "corp"}, "priya", "priya", "d-x", nil},
		{"unknown domain", connector.Scopes{Domain: "nope"}, "priya", "", "", errUnknownDomain},
		{"disabled domain", connector.Scopes{Domain: "old"}, "priya", "", "", errUnknownDomain},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := newTestConn(ts)
			name, domain, err := p.resolveUserDomain(t.Context(), tt.username, tt.scopes, adminTok)
			if tt.wantErr != nil {
				if !errors.Is(err, tt.wantErr) {
					t.Fatalf("expected %v, got %v", tt.wantErr, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("resolveUserDomain: %v", err)
			}
			if name != tt.wantName || domain.ID != tt.wantDomain {
				t.Fatalf("got (%q, %q), want (%q, %q)", name, domain.ID, tt.wantName, tt.wantDomain)
			}
		})
	}
}

func TestLogin_FormDomain(t *testing.T) {
	fk := newFakeKeystone(t)
	fk.domains["d-corp"] = keystoneDomain{ID: "d-corp", Name: "corp", Enabled: true}
	fk.addUser("d-corp", "priya", "pw", "u-priya", true)
	fk.userAssignments["u-priya"] = priyaAssignments
	ts := httptest.NewServer(fk)
	defer ts.Close()

	p := newTestConn(ts)
	id, valid, err := p.Login(t.Context(), connector.Scopes{Groups: true, Domain: "corp"}, "priya", "pw")
	if err != nil || !valid || id.UserID != "u-priya" {
		t.Fatalf("login with domain field failed: valid=%v err=%v id=%+v", valid, err, id)
	}

	// An unknown domain is a plain failed sign-in (vague message), not a 500.
	_, valid, err = p.Login(t.Context(), connector.Scopes{Domain: "nope"}, "priya", "pw")
	if err != nil || valid {
		t.Fatalf("unknown domain: expected (false, nil), got (%v, %v)", valid, err)
	}
}

func TestShowDomainField(t *testing.T) {
	for _, show := range []bool{false, true} {
		c := &Config{Host: "https://ks.example.com/keystone", Domain: "default", ShowDomainField: show}
		got, err := c.Open("keystone", slog.Default())
		if err != nil {
			t.Fatal(err)
		}
		df, ok := got.(connector.DomainFieldConnector)
		if !ok {
			t.Fatal("keystone connector must implement connector.DomainFieldConnector")
		}
		if df.ShowDomainField() != show {
			t.Fatalf("ShowDomainField() = %v, want %v", df.ShowDomainField(), show)
		}
	}
}

func TestPrompt(t *testing.T) {
	tests := []struct {
		name                  string
		allowDomainInUsername bool
		want                  string
	}{
		{
			name: "default",
			want: "username",
		},
		{
			name:                  "allowDomainInUsername",
			allowDomainInUsername: true,
			want:                  "username (or username@domain)",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := &conn{AllowDomainInUsername: tt.allowDomainInUsername}
			if got := p.Prompt(); got != tt.want {
				t.Errorf("Prompt() = %q, want %q", got, tt.want)
			}
		})
	}
}
