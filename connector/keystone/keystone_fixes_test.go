package keystone

import (
	"encoding/json"
	"encoding/pem"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/dexidp/dex/connector"
)

// noAdminToken fails the test if the service-account token is requested.
func noAdminToken(t *testing.T) func() (string, error) {
	t.Helper()
	return func() (string, error) {
		t.Fatal("admin token must not be requested")
		return "", nil
	}
}

// fakeKeystone is a small stateful Keystone stub.
type fakeKeystone struct {
	t *testing.T

	mu sync.Mutex
	// users by "<domainID>/<name>" -> password
	passwords map[string]string
	userIDs   map[string]string // "<domainID>/<name>" -> user ID
	// valid user tokens -> token body
	tokens map[string]tokenInfo
	// domains by ID
	domains map[string]keystoneDomain
	// users by ID
	users map[string]userResponse
	// local group memberships by user ID
	localGroups map[string][]keystoneGroup
	// role_assignments body by user ID ("effective" query) and by group ID
	userAssignments  map[string]string
	groupAssignments map[string]string
	// body for "?scope.system=all" (all system assignments)
	systemAssignments string
	// status overrides by URL path suffix
	statusFor map[string]int

	calls []string // "METHOD path?query"
}

const fakeAdminToken = "admin-tok"

func newFakeKeystone(t *testing.T) *fakeKeystone {
	return &fakeKeystone{
		t:                t,
		passwords:        map[string]string{},
		userIDs:          map[string]string{},
		tokens:           map[string]tokenInfo{},
		domains:          map[string]keystoneDomain{"default": {ID: "default", Name: "Default", Enabled: true}},
		users:            map[string]userResponse{},
		localGroups:      map[string][]keystoneGroup{},
		userAssignments:  map[string]string{},
		groupAssignments: map[string]string{},
		statusFor:        map[string]int{},
	}
}

func (f *fakeKeystone) addUser(domainID, name, pass, id string, enabled bool) {
	f.passwords[domainID+"/"+name] = pass
	f.userIDs[domainID+"/"+name] = id
	u := userResponse{}
	u.User.ID = id
	u.User.Name = name
	u.User.DomainID = domainID
	u.User.Enabled = &enabled
	f.users[id] = u
}

func (f *fakeKeystone) called(substr string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, c := range f.calls {
		if strings.Contains(c, substr) {
			n++
		}
	}
	return n
}

func (f *fakeKeystone) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, r.Method+" "+r.URL.Path+"?"+r.URL.RawQuery)
	for suffix, code := range f.statusFor {
		if strings.HasSuffix(r.URL.Path, suffix) {
			w.WriteHeader(code)
			return
		}
	}
	path := r.URL.Path
	switch {
	case path == "/v3/auth/tokens" && r.Method == http.MethodPost:
		var body struct {
			Auth struct {
				Identity struct {
					Password struct {
						User struct {
							Name     string         `json:"name"`
							Domain   domainKeystone `json:"domain"`
							Password string         `json:"password"`
						} `json:"user"`
					} `json:"password"`
				} `json:"identity"`
			} `json:"auth"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		u := body.Auth.Identity.Password.User
		if u.Name == "admin" {
			w.Header().Set("X-Subject-Token", fakeAdminToken)
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(tokenResponse{})
			return
		}
		key := u.Domain.ID + "/" + u.Name
		want, ok := f.passwords[key]
		if !ok || want != u.Password {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		id := f.userIDs[key]
		tok := "user-tok-" + id
		info := tokenInfo{User: userKeystone{ID: id, Name: u.Name, Domain: domainKeystone{ID: u.Domain.ID}}}
		f.tokens[tok] = info
		w.Header().Set("X-Subject-Token", tok)
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(tokenResponse{Token: info})
	case path == "/v3/auth/tokens" && r.Method == http.MethodGet:
		info, ok := f.tokens[r.Header.Get("X-Subject-Token")]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_ = json.NewEncoder(w).Encode(tokenResponse{Token: info})
	case path == "/v3/domains":
		name := r.URL.Query().Get("name")
		resp := keystoneDomainsResponse{}
		for _, d := range f.domains {
			if d.Name == name {
				resp.Domains = append(resp.Domains, d)
			}
		}
		_ = json.NewEncoder(w).Encode(resp)
	case strings.HasPrefix(path, "/v3/domains/"):
		d, ok := f.domains[strings.TrimPrefix(path, "/v3/domains/")]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_ = json.NewEncoder(w).Encode(keystoneDomainResponse{Domain: d})
	case path == "/v3/groups":
		_ = json.NewEncoder(w).Encode(groupsResponse{})
	case strings.HasPrefix(path, "/v3/users/") && strings.HasSuffix(path, "/groups"):
		id := strings.TrimSuffix(strings.TrimPrefix(path, "/v3/users/"), "/groups")
		_ = json.NewEncoder(w).Encode(groupsResponse{Groups: f.localGroups[id]})
	case strings.HasPrefix(path, "/v3/users/"):
		u, ok := f.users[strings.TrimPrefix(path, "/v3/users/")]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_ = json.NewEncoder(w).Encode(u)
	case path == "/v3/role_assignments":
		q := r.URL.Query()
		body := `{"role_assignments": []}`
		if q.Has("scope.system") {
			if f.systemAssignments != "" {
				body = f.systemAssignments
			}
			_, _ = w.Write([]byte(body))
			return
		}
		if id := q.Get("user.id"); id != "" {
			if b, ok := f.userAssignments[id]; ok {
				body = b
			}
		}
		if id := q.Get("group.id"); id != "" {
			if b, ok := f.groupAssignments[id]; ok {
				body = b
			}
		}
		_, _ = w.Write([]byte(body))
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func newTestConn(ts *httptest.Server) *conn {
	return &conn{
		Domain:        domainKeystone{ID: "default"},
		Host:          ts.URL,
		AdminUsername: "admin",
		AdminPassword: "adminpass",
		client:        ts.Client(),
		Logger:        slog.New(slog.NewTextHandler(testDiscard{}, nil)),
		CustomerName:  "acme",
	}
}

const priyaAssignments = `{"role_assignments": [
	{"scope": {"project": {"id": "7f3a", "name": "ml-team", "domain": {"id": "corp", "name": "corp"}}},
	 "user": {"id": "u-priya"}, "role": {"id": "r1", "name": "member"}}
]}`

// --- G2: wrong password is a refusal, not a server error ---

func TestLogin_WrongPasswordIsInvalidNotError(t *testing.T) {
	fk := newFakeKeystone(t)
	fk.addUser("default", "priya", "right", "u-priya", true)
	ts := httptest.NewServer(fk)
	defer ts.Close()

	_, valid, err := newTestConn(ts).Login(t.Context(), connector.Scopes{Groups: true}, "priya", "wrong")
	if err != nil {
		t.Fatalf("expected no error for a wrong password, got %v", err)
	}
	if valid {
		t.Fatal("wrong password must not be valid")
	}
}

func TestLogin_KeystoneServerErrorHidesURL(t *testing.T) {
	fk := newFakeKeystone(t)
	fk.statusFor["/v3/auth/tokens"] = http.StatusInternalServerError
	ts := httptest.NewServer(fk)
	defer ts.Close()

	_, valid, err := newTestConn(ts).Login(t.Context(), connector.Scopes{}, "priya", "x")
	if err == nil || valid {
		t.Fatalf("expected an error for a Keystone 500, got valid=%v err=%v", valid, err)
	}
	if strings.Contains(err.Error(), ts.URL) || strings.Contains(err.Error(), "127.0.0.1") {
		t.Fatalf("error shown to the user must not contain the Keystone URL: %v", err)
	}
}

func TestLogin_InvalidKeystoneTokenIsInvalidNotError(t *testing.T) {
	fk := newFakeKeystone(t)
	ts := httptest.NewServer(fk)
	defer ts.Close()

	_, valid, err := newTestConn(ts).Login(t.Context(), connector.Scopes{}, "_TOKEN_", "expired-token")
	if err != nil || valid {
		t.Fatalf("expected (valid=false, err=nil) for an unknown token, got valid=%v err=%v", valid, err)
	}
}

// --- G3: sign-in from any domain ---

func TestResolveUserDomain(t *testing.T) {
	fk := newFakeKeystone(t)
	fk.domains["d-corp"] = keystoneDomain{ID: "d-corp", Name: "corp", Enabled: true}
	fk.domains["d-old"] = keystoneDomain{ID: "d-old", Name: "old", Enabled: false}
	ts := httptest.NewServer(fk)
	defer ts.Close()

	adminTok := func() (string, error) { return fakeAdminToken, nil }

	tests := []struct {
		name         string
		allow        bool
		userDomainID string
		scopes       connector.Scopes
		username     string
		wantName     string
		wantDomain   string
	}{
		{"default domain", false, "", connector.Scopes{}, "priya", "priya", "default"},
		{"configured user domain", false, "d-corp", connector.Scopes{}, "priya", "priya", "d-corp"},
		{"@ ignored when not allowed", false, "", connector.Scopes{}, "priya@corp", "priya@corp", "default"},
		{"domain by name", true, "", connector.Scopes{}, "priya@corp", "priya", "d-corp"},
		{"domain by ID", true, "", connector.Scopes{}, "priya@d-corp", "priya", "d-corp"},
		{"email-style username", true, "", connector.Scopes{}, "priya@acme.com", "priya@acme.com", "default"},
		{"disabled domain not used", true, "", connector.Scopes{}, "priya@old", "priya@old", "default"},
		{"scope wins", true, "", connector.Scopes{DomainID: "d-x"}, "priya@corp", "priya@corp", "d-x"},
		{"trailing @", true, "", connector.Scopes{}, "priya@", "priya@", "default"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := newTestConn(ts)
			p.AllowDomainInUsername = tt.allow
			p.UserDomainID = tt.userDomainID
			name, domain, err := p.resolveUserDomain(t.Context(), tt.username, tt.scopes, adminTok)
			if err != nil {
				t.Fatalf("resolveUserDomain error: %v", err)
			}
			if name != tt.wantName || domain.ID != tt.wantDomain {
				t.Fatalf("got (%q, %q), want (%q, %q)", name, domain.ID, tt.wantName, tt.wantDomain)
			}
		})
	}
}

func TestLogin_UserFromOtherDomain(t *testing.T) {
	fk := newFakeKeystone(t)
	fk.domains["d-corp"] = keystoneDomain{ID: "d-corp", Name: "corp", Enabled: true}
	fk.addUser("d-corp", "priya", "pw", "u-priya", true)
	fk.userAssignments["u-priya"] = priyaAssignments
	ts := httptest.NewServer(fk)
	defer ts.Close()

	p := newTestConn(ts)
	p.AllowDomainInUsername = true
	id, valid, err := p.Login(t.Context(), connector.Scopes{Groups: true}, "priya@corp", "pw")
	if err != nil || !valid {
		t.Fatalf("login failed: valid=%v err=%v", valid, err)
	}
	if id.UserID != "u-priya" || len(id.Groups) != 1 || id.Groups[0] != "acme-p-7f3a-member" {
		t.Fatalf("unexpected identity: %+v", id)
	}
	if n := fk.called("POST /v3/auth/tokens"); n != 2 { // admin once + user once
		t.Fatalf("expected the admin token to be fetched once (2 auth calls), got %d", n)
	}
}

func TestLogin_DomainLookupForbiddenIsClearError(t *testing.T) {
	fk := newFakeKeystone(t)
	fk.statusFor["/v3/domains"] = http.StatusForbidden
	ts := httptest.NewServer(fk)
	defer ts.Close()

	p := newTestConn(ts)
	p.AllowDomainInUsername = true
	_, _, err := p.Login(t.Context(), connector.Scopes{}, "priya@corp", "pw")
	if err == nil || !strings.Contains(err.Error(), "permission") {
		t.Fatalf("expected a permission error, got %v", err)
	}
}

// --- G1: refresh no longer depends on the user's Keystone token ---

func TestLogin_PasswordUserTokenNotStored(t *testing.T) {
	fk := newFakeKeystone(t)
	fk.addUser("default", "priya", "pw", "u-priya", true)
	ts := httptest.NewServer(fk)
	defer ts.Close()

	id, _, err := newTestConn(ts).Login(t.Context(), connector.Scopes{}, "priya", "pw")
	if err != nil {
		t.Fatal(err)
	}
	var data connectorData
	if err := json.Unmarshal(id.ConnectorData, &data); err != nil {
		t.Fatal(err)
	}
	if data.Token != "" || data.Federated {
		t.Fatalf("password user's Keystone token must not be stored, got %+v", data)
	}
}

func TestRefresh_SurvivesKeystoneTokenExpiry(t *testing.T) {
	fk := newFakeKeystone(t)
	fk.addUser("default", "priya", "pw", "u-priya", true)
	fk.userAssignments["u-priya"] = priyaAssignments
	ts := httptest.NewServer(fk)
	defer ts.Close()

	p := newTestConn(ts)
	s := connector.Scopes{Groups: true, OfflineAccess: true}
	id, _, err := p.Login(t.Context(), s, "priya", "pw")
	if err != nil {
		t.Fatal(err)
	}

	fk.mu.Lock()
	fk.tokens = map[string]tokenInfo{} // every user token expired
	fk.mu.Unlock()

	got, err := p.Refresh(t.Context(), s, id)
	if err != nil {
		t.Fatalf("refresh must not depend on the user's Keystone token: %v", err)
	}
	if len(got.Groups) != 1 || got.Groups[0] != "acme-p-7f3a-member" {
		t.Fatalf("unexpected groups after refresh: %v", got.Groups)
	}
}

func TestRefresh_LegacyStoredTokenExpiredFallsBack(t *testing.T) {
	fk := newFakeKeystone(t)
	fk.addUser("default", "priya", "pw", "u-priya", true)
	ts := httptest.NewServer(fk)
	defer ts.Close()

	legacy, _ := json.Marshal(map[string]string{"token": "long-gone"})
	id := connector.Identity{UserID: "u-priya", Username: "priya", ConnectorData: legacy}
	if _, err := newTestConn(ts).Refresh(t.Context(), connector.Scopes{Groups: true}, id); err != nil {
		t.Fatalf("legacy session with an expired token should refresh via the service account: %v", err)
	}
}

func TestRefresh_FederatedExpiredTokenRequiresSignIn(t *testing.T) {
	fk := newFakeKeystone(t)
	fk.addUser("default", "sam", "pw", "u-sam", true)
	ts := httptest.NewServer(fk)
	defer ts.Close()

	data, _ := json.Marshal(connectorData{Token: "expired-sso", Federated: true})
	id := connector.Identity{UserID: "u-sam", Username: "sam", ConnectorData: data}
	_, err := newTestConn(ts).Refresh(t.Context(), connector.Scopes{Groups: true}, id)
	if err == nil || !strings.Contains(err.Error(), "sign in again") {
		t.Fatalf("expected a sign-in-again error, got %v", err)
	}
}

// --- G10: disabled users can't refresh ---

func TestRefresh_DisabledUser(t *testing.T) {
	fk := newFakeKeystone(t)
	fk.addUser("default", "priya", "pw", "u-priya", false)
	ts := httptest.NewServer(fk)
	defer ts.Close()

	id := connector.Identity{UserID: "u-priya", Username: "priya", ConnectorData: []byte(`{}`)}
	_, err := newTestConn(ts).Refresh(t.Context(), connector.Scopes{}, id)
	if err == nil || !strings.Contains(err.Error(), "disabled") {
		t.Fatalf("expected a disabled-user error, got %v", err)
	}
}

func TestRefresh_DeletedUser(t *testing.T) {
	fk := newFakeKeystone(t)
	ts := httptest.NewServer(fk)
	defer ts.Close()

	id := connector.Identity{UserID: "u-gone", ConnectorData: []byte(`{}`)}
	_, err := newTestConn(ts).Refresh(t.Context(), connector.Scopes{}, id)
	if err == nil || !strings.Contains(err.Error(), "does not exist") {
		t.Fatalf("expected does-not-exist error, got %v", err)
	}
}

// --- G4: Keystone failures are not silent ---

func TestGetAllGroupsForUser_ForbiddenIsError(t *testing.T) {
	for _, suffix := range []string{"/groups", "/v3/role_assignments"} {
		t.Run(suffix, func(t *testing.T) {
			fk := newFakeKeystone(t)
			fk.statusFor[suffix] = http.StatusForbidden
			ts := httptest.NewServer(fk)
			defer ts.Close()

			info := &tokenInfo{User: userKeystone{ID: "u1"}}
			_, err := getAllGroupsForUser(t.Context(), ts.Client(), ts.URL, "tok", "acme", "", false, info, slog.New(slog.NewTextHandler(testDiscard{}, nil)))
			if err == nil || !strings.Contains(err.Error(), "permissions") {
				t.Fatalf("expected a permissions error for 403 on %s, got %v", suffix, err)
			}
		})
	}
}

func TestGetUser_ServerErrorIsError(t *testing.T) {
	fk := newFakeKeystone(t)
	fk.statusFor["/v3/users/u1"] = http.StatusInternalServerError
	ts := httptest.NewServer(fk)
	defer ts.Close()

	u, err := getUser(t.Context(), ts.Client(), ts.URL, "u1", "tok")
	if err == nil || u != nil {
		t.Fatalf("expected an error for a 500, got user=%v err=%v", u, err)
	}
}

// --- G8 / G9: fewer calls; group and inherited roles via "effective" ---

func TestGetAllGroupsForUser_EffectiveAndFewerCalls(t *testing.T) {
	fk := newFakeKeystone(t)
	fk.localGroups["u1"] = []keystoneGroup{
		{ID: "g1", Name: "ml-engineers", DomainID: "default"},
		{ID: "g2", Name: "fraud", DomainID: "default"},
	}
	// Keystone's effective mode returns the group- and inherited-roles as
	// plain project rows for the user.
	fk.userAssignments["u1"] = `{"role_assignments": [
		{"scope": {"project": {"id": "7f3a"}}, "user": {"id": "u1"}, "role": {"id": "r", "name": "member"}},
		{"scope": {"project": {"id": "team-b"}}, "user": {"id": "u1"}, "role": {"id": "r", "name": "member"}}
	]}`
	ts := httptest.NewServer(fk)
	defer ts.Close()

	info := &tokenInfo{User: userKeystone{ID: "u1"}}
	groups, err := getAllGroupsForUser(t.Context(), ts.Client(), ts.URL, "tok", "acme", "", false, info, slog.New(slog.NewTextHandler(testDiscard{}, nil)))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"keystone:default/ml-engineers", "keystone:default/fraud", "acme-p-7f3a-member", "acme-p-team-b-member"}
	if strings.Join(groups, ",") != strings.Join(want, ",") {
		t.Fatalf("got %v, want %v", groups, want)
	}
	if n := fk.called("GET /v3/groups?"); n != 0 {
		t.Fatalf("full group list should not be fetched when names are known, got %d calls", n)
	}
	if n := fk.called("group.id="); n != 0 {
		t.Fatalf("local groups are covered by effective mode; expected no per-group calls, got %d", n)
	}
	if n := fk.called("effective"); n != 1 {
		t.Fatalf("expected one effective role_assignments call, got %d", n)
	}
}

// Roles inherited from a domain come back from effective mode as one row per
// project. They must stay one domain group (as KAAP's RBAC expects, and to
// keep tokens small). Roles inherited from a parent project stay one group
// for the parent unless expandParentProjectRoles is on.
func TestGetAllGroupsForUser_DomainInheritedRolesStayOneDomainGroup(t *testing.T) {
	fk := newFakeKeystone(t)
	const (
		userInherit  = `"links": {"assignment": "http://ks/v3/OS-INHERIT/domains/3fa2/users/u1/roles/ra/inherited_to_projects"}`
		groupInherit = `"links": {"assignment": "http://ks/v3/OS-INHERIT/domains/3fa2/groups/g1/roles/rm/inherited_to_projects", "membership": "http://ks/v3/groups/g1/users/u1"}`
		deptInherit  = `"links": {"assignment": "http://ks/v3/OS-INHERIT/projects/dept/users/u1/roles/rm/inherited_to_projects"}`
		direct       = `"links": {"assignment": "http://ks/v3/projects/7f3a/users/u1/roles/rm"}`
	)
	fk.userAssignments["u1"] = `{"role_assignments": [
		{"scope": {"project": {"id": "p1", "domain": {"id": "3fa2", "name": "cust-a"}}}, "user": {"id": "u1"}, "role": {"id": "ra", "name": "admin"}, ` + userInherit + `},
		{"scope": {"project": {"id": "p2", "domain": {"id": "3fa2", "name": "cust-a"}}}, "user": {"id": "u1"}, "role": {"id": "ra", "name": "admin"}, ` + userInherit + `},
		{"scope": {"project": {"id": "p3", "domain": {"id": "3fa2", "name": "cust-a"}}}, "user": {"id": "u1"}, "role": {"id": "ra", "name": "admin"}, ` + userInherit + `},
		{"scope": {"project": {"id": "p1", "domain": {"id": "3fa2", "name": "cust-a"}}}, "user": {"id": "u1"}, "role": {"id": "rm", "name": "member"}, ` + groupInherit + `},
		{"scope": {"project": {"id": "p2", "domain": {"id": "3fa2", "name": "cust-a"}}}, "user": {"id": "u1"}, "role": {"id": "rm", "name": "member"}, ` + groupInherit + `},
		{"scope": {"project": {"id": "team", "domain": {"id": "3fa2", "name": "cust-a"}}}, "user": {"id": "u1"}, "role": {"id": "rm", "name": "member"}, ` + deptInherit + `},
		{"scope": {"project": {"id": "team2", "domain": {"id": "3fa2", "name": "cust-a"}}}, "user": {"id": "u1"}, "role": {"id": "rm", "name": "member"}, ` + deptInherit + `},
		{"scope": {"project": {"id": "7f3a", "domain": {"id": "3fa2", "name": "cust-a"}}}, "user": {"id": "u1"}, "role": {"id": "rm", "name": "member"}, ` + direct + `},
		{"scope": {"domain": {"id": "3fa2", "name": "cust-a"}}, "user": {"id": "u1"}, "role": {"id": "ra", "name": "admin"}, "links": {"assignment": "http://ks/v3/domains/3fa2/users/u1/roles/ra"}}
	]}`
	ts := httptest.NewServer(fk)
	defer ts.Close()
	logger := slog.New(slog.NewTextHandler(testDiscard{}, nil))
	info := &tokenInfo{User: userKeystone{ID: "u1"}}

	// Default: the parent project's role is one group for the parent, as
	// the non-effective listing gave before.
	groups, err := getAllGroupsForUser(t.Context(), ts.Client(), ts.URL, "tok", "acme", "", false, info, logger)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"acme-d-3fa2-admin", "acme-d-3fa2-member", "acme-p-dept-member", "acme-p-7f3a-member"}
	if strings.Join(groups, ",") != strings.Join(want, ",") {
		t.Fatalf("got %v, want %v", groups, want)
	}

	// expandParentProjectRoles: one group per sub-project instead. Domain
	// roles still stay one domain group.
	groups, err = getAllGroupsForUser(t.Context(), ts.Client(), ts.URL, "tok", "acme", "", true, info, logger)
	if err != nil {
		t.Fatal(err)
	}
	want = []string{"acme-d-3fa2-admin", "acme-d-3fa2-member", "acme-p-team-member", "acme-p-team2-member", "acme-p-7f3a-member"}
	if strings.Join(groups, ",") != strings.Join(want, ",") {
		t.Fatalf("expand parent roles: got %v, want %v", groups, want)
	}

	// With a project:<id> scope the domain groups still come through, as
	// domain-scoped rows always did.
	fk.mu.Lock()
	fk.statusFor["/v3/projects/p1"] = http.StatusOK
	fk.mu.Unlock()
	groups, err = getAllGroupsForUser(t.Context(), ts.Client(), ts.URL, "tok", "acme", "p1", false, info, logger)
	if err != nil {
		t.Fatal(err)
	}
	want = []string{"acme-d-3fa2-admin", "acme-d-3fa2-member"}
	if strings.Join(groups, ",") != strings.Join(want, ",") {
		t.Fatalf("project scope: got %v, want %v", groups, want)
	}
}

func TestInheritedFromDomain(t *testing.T) {
	tests := []struct {
		link   string
		domain string
		ok     bool
	}{
		{"http://ks/v3/OS-INHERIT/domains/3fa2/users/u1/roles/r/inherited_to_projects", "3fa2", true},
		{"https://ks.example/keystone/v3/OS-INHERIT/domains/default/groups/g/roles/r/inherited_to_projects", "default", true},
		{"http://ks/v3/OS-INHERIT/projects/dept/users/u1/roles/r/inherited_to_projects", "", false},
		{"http://ks/v3/domains/3fa2/users/u1/roles/r", "", false},
		{"http://ks/v3/OS-INHERIT/domains/", "", false},
		{"", "", false},
	}
	for _, tt := range tests {
		var ra roleAssignment
		ra.Links.Assignment = tt.link
		got, ok := inheritedFromDomain(ra)
		if got != tt.domain || ok != tt.ok {
			t.Errorf("inheritedFromDomain(%q) = %q, %v; want %q, %v", tt.link, got, ok, tt.domain, tt.ok)
		}
	}
}

func TestInheritedFromProject(t *testing.T) {
	tests := []struct {
		link    string
		project string
		ok      bool
	}{
		{"http://ks/v3/OS-INHERIT/projects/dept/users/u1/roles/r/inherited_to_projects", "dept", true},
		{"https://ks.example/keystone/v3/OS-INHERIT/projects/a1b2/groups/g/roles/r/inherited_to_projects", "a1b2", true},
		{"http://ks/v3/OS-INHERIT/domains/3fa2/users/u1/roles/r/inherited_to_projects", "", false},
		{"http://ks/v3/projects/7f3a/users/u1/roles/r", "", false},
		{"http://ks/v3/OS-INHERIT/projects/", "", false},
		{"", "", false},
	}
	for _, tt := range tests {
		var ra roleAssignment
		ra.Links.Assignment = tt.link
		got, ok := inheritedFromProject(ra)
		if got != tt.project || ok != tt.ok {
			t.Errorf("inheritedFromProject(%q) = %q, %v; want %q, %v", tt.link, got, ok, tt.project, tt.ok)
		}
	}
}

// The option reaches the connector from the JSON config, for both
// connector types.
func TestExpandParentProjectRolesConfig(t *testing.T) {
	var c Config
	if err := json.Unmarshal([]byte(`{"expandParentProjectRoles": true}`), &c); err != nil {
		t.Fatal(err)
	}
	if !c.ExpandParentProjectRoles {
		t.Fatal("keystone: expandParentProjectRoles not read")
	}
	var f FederationConfig
	if err := json.Unmarshal([]byte(`{"expandParentProjectRoles": true}`), &f); err != nil {
		t.Fatal(err)
	}
	if !f.ExpandParentProjectRoles {
		t.Fatal("keystonefed: expandParentProjectRoles not read")
	}
}

func TestGetAllGroupsForUser_SSOGroupRolesStillLookedUp(t *testing.T) {
	fk := newFakeKeystone(t)
	fk.groupAssignments["g-sso"] = `{"role_assignments": [
		{"scope": {"project": {"id": "7f3a"}}, "group": {"id": "g-sso"}, "role": {"id": "r", "name": "admin"}}
	]}`
	ts := httptest.NewServer(fk)
	defer ts.Close()

	info := &tokenInfo{User: userKeystone{ID: "u1"}}
	info.User.OSFederation = &struct {
		Groups           []keystoneGroup `json:"groups"`
		IdentityProvider struct {
			ID string `json:"id"`
		} `json:"identity_provider"`
		Protocol struct {
			ID string `json:"id"`
		} `json:"protocol"`
	}{Groups: []keystoneGroup{{ID: "g-sso", Name: "sso-admins", DomainID: "default"}}}

	groups, err := getAllGroupsForUser(t.Context(), ts.Client(), ts.URL, "tok", "acme", "", false, info, slog.New(slog.NewTextHandler(testDiscard{}, nil)))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"keystone:default/sso-admins", "acme-p-7f3a-admin"}
	if strings.Join(groups, ",") != strings.Join(want, ",") {
		t.Fatalf("got %v, want %v", groups, want)
	}
	if n := fk.called("group.id=g-sso"); n != 1 {
		t.Fatalf("expected one role lookup for the SSO group, got %d", n)
	}
}

func TestGetAllGroupsForUser_SystemRolesKept(t *testing.T) {
	// Keystone's effective mode drops system rows, so they come from one
	// separate list call, filtered to the user and the user's groups.
	fk := newFakeKeystone(t)
	fk.localGroups["u1"] = []keystoneGroup{{ID: "g1", Name: "ops", DomainID: "default"}}
	fk.systemAssignments = `{"role_assignments": [
		{"scope": {"system": {"all": true}}, "user": {"id": "u1"}, "role": {"id": "r1", "name": "reader"}},
		{"scope": {"system": {"all": true}}, "group": {"id": "g1"}, "role": {"id": "r2", "name": "admin"}},
		{"scope": {"system": {"all": true}}, "user": {"id": "someone-else"}, "role": {"id": "r3", "name": "member"}},
		{"scope": {"system": {"all": true}}, "group": {"id": "other-group"}, "role": {"id": "r4", "name": "auditor"}}
	]}`
	ts := httptest.NewServer(fk)
	defer ts.Close()

	info := &tokenInfo{User: userKeystone{ID: "u1"}}
	groups, err := getAllGroupsForUser(t.Context(), ts.Client(), ts.URL, "tok", "acme", "", false, info, slog.New(slog.NewTextHandler(testDiscard{}, nil)))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"keystone:default/ops", "acme-s-reader", "acme-s-admin"}
	if strings.Join(groups, ",") != strings.Join(want, ",") {
		t.Fatalf("got %v, want %v", groups, want)
	}
	if n := fk.called("scope.system=all"); n != 1 {
		t.Fatalf("expected one system role_assignments call, got %d", n)
	}
}

// systemStatusServer wraps fk so that the system role_assignments list
// answers with status.
func systemStatusServer(fk *fakeKeystone, status int) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Has("scope.system") {
			w.WriteHeader(status)
			return
		}
		fk.ServeHTTP(w, r)
	}))
}

func TestGetAllGroupsForUser_SystemListForbiddenIsSkipped(t *testing.T) {
	// A deployment whose policy forbids listing system assignments must
	// still sign users in, with their project roles, just no system roles.
	fk := newFakeKeystone(t)
	fk.userAssignments["u1"] = `{"role_assignments": [
		{"scope": {"project": {"id": "7f3a"}}, "user": {"id": "u1"}, "role": {"id": "r", "name": "member"}}
	]}`
	ts := systemStatusServer(fk, http.StatusForbidden)
	defer ts.Close()

	info := &tokenInfo{User: userKeystone{ID: "u1"}}
	groups, err := getAllGroupsForUser(t.Context(), ts.Client(), ts.URL, "tok", "acme", "", false, info, slog.New(slog.NewTextHandler(testDiscard{}, nil)))
	if err != nil {
		t.Fatalf("a 403 on the system list must not fail sign-in: %v", err)
	}
	if strings.Join(groups, ",") != "acme-p-7f3a-member" {
		t.Fatalf("got %v, want the project role only", groups)
	}
}

func TestGetAllGroupsForUser_SystemListServerErrorIsError(t *testing.T) {
	fk := newFakeKeystone(t)
	ts := systemStatusServer(fk, http.StatusInternalServerError)
	defer ts.Close()

	info := &tokenInfo{User: userKeystone{ID: "u1"}}
	_, err := getAllGroupsForUser(t.Context(), ts.Client(), ts.URL, "tok", "acme", "", false, info, slog.New(slog.NewTextHandler(testDiscard{}, nil)))
	if err == nil || !strings.Contains(err.Error(), "system role assignments") {
		t.Fatalf("expected a system role assignments error for a 500, got %v", err)
	}
}

// --- keystonefed: same refresh rules as the password connector ---

func newTestFedConn(t *testing.T, ts *httptest.Server) *FederationConnector {
	t.Helper()
	return newTestFederationConnector(t, FederationConfig{
		Domain:              "default",
		Host:                ts.URL,
		AdminUsername:       "admin",
		AdminPassword:       "adminpass",
		CustomerName:        "acme",
		ShibbolethLoginPath: "/sso/idp/Shibboleth.sso/Login",
		FederationAuthPath:  "/keystone/v3/OS-FEDERATION/identity_providers/idp/protocols/saml2/auth",
	})
}

func fedSession(t *testing.T, userID, token string) connector.Identity {
	t.Helper()
	data, err := json.Marshal(connectorData{Token: token, Federated: true})
	if err != nil {
		t.Fatal(err)
	}
	return connector.Identity{UserID: userID, Username: userID, ConnectorData: data}
}

func TestFederationRefresh_DisabledUser(t *testing.T) {
	fk := newFakeKeystone(t)
	fk.addUser("default", "sam", "pw", "u-sam", false)
	fk.tokens["sso-tok"] = tokenInfo{User: userKeystone{ID: "u-sam", Name: "sam"}}
	ts := httptest.NewServer(fk)
	defer ts.Close()

	_, err := newTestFedConn(t, ts).Refresh(t.Context(), connector.Scopes{Groups: true}, fedSession(t, "u-sam", "sso-tok"))
	if err == nil || !strings.Contains(err.Error(), "disabled") {
		t.Fatalf("expected a disabled-user error, got %v", err)
	}
}

func TestFederationRefresh_ExpiredTokenRequiresSignIn(t *testing.T) {
	// Before: the expired token was ignored and refresh went on without the
	// SSO groups, silently shrinking the user's access.
	fk := newFakeKeystone(t)
	fk.addUser("default", "sam", "pw", "u-sam", true)
	ts := httptest.NewServer(fk)
	defer ts.Close()

	_, err := newTestFedConn(t, ts).Refresh(t.Context(), connector.Scopes{Groups: true}, fedSession(t, "u-sam", "expired-sso"))
	if err == nil || !strings.Contains(err.Error(), "sign in again") {
		t.Fatalf("expected a sign-in-again error, got %v", err)
	}
}

func TestFederationRefresh_ValidTokenKeepsGroups(t *testing.T) {
	fk := newFakeKeystone(t)
	fk.addUser("default", "sam", "pw", "u-sam", true)
	info := tokenInfo{User: userKeystone{ID: "u-sam", Name: "sam"}}
	info.User.OSFederation = &struct {
		Groups           []keystoneGroup `json:"groups"`
		IdentityProvider struct {
			ID string `json:"id"`
		} `json:"identity_provider"`
		Protocol struct {
			ID string `json:"id"`
		} `json:"protocol"`
	}{Groups: []keystoneGroup{{ID: "g-sso", Name: "sso-admins", DomainID: "default"}}}
	fk.tokens["sso-tok"] = info
	fk.groupAssignments["g-sso"] = `{"role_assignments": [
		{"scope": {"project": {"id": "7f3a"}}, "group": {"id": "g-sso"}, "role": {"id": "r", "name": "admin"}}
	]}`
	ts := httptest.NewServer(fk)
	defer ts.Close()

	got, err := newTestFedConn(t, ts).Refresh(t.Context(), connector.Scopes{Groups: true}, fedSession(t, "u-sam", "sso-tok"))
	if err != nil {
		t.Fatal(err)
	}
	want := "keystone:default/sso-admins,acme-p-7f3a-admin"
	if strings.Join(got.Groups, ",") != want {
		t.Fatalf("got %v, want %s", got.Groups, want)
	}
}

// --- G5: custom CA ---

func TestOpen_RootCA(t *testing.T) {
	fk := newFakeKeystone(t)
	fk.addUser("default", "priya", "pw", "u-priya", true)
	ts := httptest.NewTLSServer(fk)
	defer ts.Close()

	caPath := filepath.Join(t.TempDir(), "ca.pem")
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ts.Certificate().Raw})
	if err := os.WriteFile(caPath, pemBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	logger := slog.New(slog.NewTextHandler(testDiscard{}, nil))
	c, err := (&Config{Host: ts.URL, AdminUsername: "admin", AdminPassword: "x", Domain: "default", RootCA: caPath, CustomerName: "acme"}).Open("ks", logger)
	if err != nil {
		t.Fatalf("Open with rootCA: %v", err)
	}
	if _, valid, err := c.(*conn).Login(t.Context(), connector.Scopes{}, "priya", "pw"); err != nil || !valid {
		t.Fatalf("login over TLS with the custom CA failed: valid=%v err=%v", valid, err)
	}

	// Without the CA the private certificate is rejected.
	c2, err := (&Config{Host: ts.URL, AdminUsername: "admin", AdminPassword: "x", Domain: "default"}).Open("ks", logger)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := c2.(*conn).Login(t.Context(), connector.Scopes{}, "priya", "pw"); err == nil {
		t.Fatal("expected a TLS error without the custom CA")
	}
}

func TestOpen_RootCAData(t *testing.T) {
	fk := newFakeKeystone(t)
	fk.addUser("default", "priya", "pw", "u-priya", true)
	ts := httptest.NewTLSServer(fk)
	defer ts.Close()

	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ts.Certificate().Raw})
	logger := slog.New(slog.NewTextHandler(testDiscard{}, nil))
	c, err := (&Config{Host: ts.URL, AdminUsername: "admin", AdminPassword: "x", Domain: "default", RootCAData: string(pemBytes), CustomerName: "acme"}).Open("ks", logger)
	if err != nil {
		t.Fatalf("Open with rootCAData: %v", err)
	}
	if _, valid, err := c.(*conn).Login(t.Context(), connector.Scopes{}, "priya", "pw"); err != nil || !valid {
		t.Fatalf("login over TLS with the inline CA failed: valid=%v err=%v", valid, err)
	}

	// The JSON name the gRPC API sends.
	var cfg Config
	if err := json.Unmarshal([]byte(`{"rootCAData":"x"}`), &cfg); err != nil || cfg.RootCAData != "x" {
		t.Fatalf("rootCAData not read from JSON: %+v, %v", cfg, err)
	}

	if _, err := (&Config{RootCAData: "not a cert"}).Open("ks", logger); err == nil {
		t.Fatal("expected an error for rootCAData with no certificates")
	}
}

func TestOpen_RootCAErrors(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(testDiscard{}, nil))
	if _, err := (&Config{RootCA: "/does/not/exist.pem"}).Open("ks", logger); err == nil {
		t.Fatal("expected an error for a missing rootCA file")
	}
	bad := filepath.Join(t.TempDir(), "bad.pem")
	_ = os.WriteFile(bad, []byte("not a cert"), 0o600)
	if _, err := (&Config{RootCA: bad}).Open("ks", logger); err == nil {
		t.Fatal("expected an error for a rootCA file with no certificates")
	}
}
