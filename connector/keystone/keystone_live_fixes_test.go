package keystone

// Live tests for the Aurora connector fixes. Like keystone_test.go they need
// a real Keystone (DEX_KEYSTONE_* env, see setupVariables) and are skipped
// otherwise.

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/dexidp/dex/connector"
)

// ksDo sends an admin request to the live Keystone and returns the status
// and body.
func ksDo(t *testing.T, token, method, u string, body any) (int, []byte) {
	t.Helper()
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, u, rd)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-Auth-Token", token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, data
}

func ksMust(t *testing.T, want []int, token, method, u string, body any) []byte {
	t.Helper()
	status, data := ksDo(t, token, method, u, body)
	if !slices.Contains(want, status) {
		t.Fatalf("%s %s: status %d, body %s", method, u, status, data)
	}
	return data
}

func liveSuffix() string { return fmt.Sprintf("%d", time.Now().UnixNano()%1_000_000_000) }

func liveCreateProject(t *testing.T, token, name, domainID, parentID string) string {
	t.Helper()
	p := map[string]any{"name": name, "domain_id": domainID, "enabled": true}
	if parentID != "" {
		p["parent_id"] = parentID
	}
	data := ksMust(t, []int{201}, token, http.MethodPost, keystoneAdminURL+"/v3/projects", map[string]any{"project": p})
	var resp struct {
		Project struct {
			ID string `json:"id"`
		} `json:"project"`
	}
	_ = json.Unmarshal(data, &resp)
	t.Cleanup(func() {
		ksDo(t, token, http.MethodPatch, keystoneAdminURL+"/v3/projects/"+resp.Project.ID, map[string]any{"project": map[string]any{"enabled": false}})
		ksDo(t, token, http.MethodDelete, keystoneAdminURL+"/v3/projects/"+resp.Project.ID, nil)
	})
	return resp.Project.ID
}

func liveCreateRole(t *testing.T, token, name string) string {
	t.Helper()
	data := ksMust(t, []int{201}, token, http.MethodPost, keystoneAdminURL+"/v3/roles", map[string]any{"role": map[string]any{"name": name}})
	var resp struct {
		Role struct {
			ID string `json:"id"`
		} `json:"role"`
	}
	_ = json.Unmarshal(data, &resp)
	t.Cleanup(func() { ksDo(t, token, http.MethodDelete, keystoneAdminURL+"/v3/roles/"+resp.Role.ID, nil) })
	return resp.Role.ID
}

func liveConn() conn {
	return conn{
		client: http.DefaultClient,
		Host:   keystoneAdminURL, Domain: domainKeystone{ID: testDomainID}, SystemScope: liveSystemScope,
		AdminUsername: adminUser, AdminPassword: adminPass,
		Logger:       slog.New(slog.NewTextHandler(io.Discard, nil)),
		CustomerName: "acme",
	}
}

// G3: a user in another domain signs in from the web form as name@domain.
func TestLive_LoginWithDomainInUsername(t *testing.T) {
	setupVariables(t)
	token, _ := getAdminToken(t, adminUser, adminPass)
	domainName := "aurora-live-" + liveSuffix()
	domainID := getOrCreateDomain(t, token, domainName)
	t.Cleanup(func() {
		ksDo(t, token, http.MethodPatch, keystoneAdminURL+"/v3/domains/"+domainID, map[string]any{"domain": map[string]any{"enabled": false}})
		ksDo(t, token, http.MethodDelete, keystoneAdminURL+"/v3/domains/"+domainID, nil)
	})
	userID := createUser(t, token, domainID, "priya", "", "pw-123")
	defer deleteResource(t, token, userID, usersURL)

	c := liveConn()
	c.AllowDomainInUsername = true

	for _, ref := range []string{domainName, domainID} {
		id, valid, err := c.Login(t.Context(), connector.Scopes{}, "priya@"+ref, "pw-123")
		if err != nil || !valid {
			t.Fatalf("priya@%s: valid=%v err=%v", ref, valid, err)
		}
		if id.UserID != userID {
			t.Fatalf("priya@%s: got user %q, want %q", ref, id.UserID, userID)
		}
	}

	// Without the domain she isn't found in "default": a refusal, not an error.
	_, valid, err := c.Login(t.Context(), connector.Scopes{}, "priya", "pw-123")
	if err != nil || valid {
		t.Fatalf("priya in default domain: want (false, nil), got (%v, %v)", valid, err)
	}
	// Unknown domain: treated as a username in the default domain.
	_, valid, err = c.Login(t.Context(), connector.Scopes{}, "priya@no-such-domain", "pw-123")
	if err != nil || valid {
		t.Fatalf("unknown domain: want (false, nil), got (%v, %v)", valid, err)
	}
}

// G1: the user's Keystone token isn't stored, and refresh works without it.
func TestLive_RefreshWithoutStoredToken(t *testing.T) {
	setupVariables(t)
	token, _ := getAdminToken(t, adminUser, adminPass)
	userID := createUser(t, token, "", "live_refresh_"+liveSuffix(), "", "pw-123")
	defer deleteResource(t, token, userID, usersURL)

	c := liveConn()
	s := connector.Scopes{Groups: true, OfflineAccess: true}
	var name string
	{
		data := ksMust(t, []int{200}, token, http.MethodGet, usersURL+userID, nil)
		var u userResponse
		_ = json.Unmarshal(data, &u)
		name = u.User.Name
	}
	id, valid, err := c.Login(t.Context(), s, name, "pw-123")
	if err != nil || !valid {
		t.Fatalf("login: valid=%v err=%v", valid, err)
	}
	var cd connectorData
	_ = json.Unmarshal(id.ConnectorData, &cd)
	if cd.Token != "" {
		t.Fatalf("Keystone token must not be stored for a password user")
	}
	if _, err := c.Refresh(t.Context(), s, id); err != nil {
		t.Fatalf("refresh: %v", err)
	}
}

// G10: a disabled user can't refresh.
func TestLive_DisabledUserCannotRefresh(t *testing.T) {
	setupVariables(t)
	token, _ := getAdminToken(t, adminUser, adminPass)
	name := "live_disabled_" + liveSuffix()
	userID := createUser(t, token, "", name, "", "pw-123")
	defer deleteResource(t, token, userID, usersURL)

	c := liveConn()
	s := connector.Scopes{Groups: true, OfflineAccess: true}
	id, valid, err := c.Login(t.Context(), s, name, "pw-123")
	if err != nil || !valid {
		t.Fatalf("login: valid=%v err=%v", valid, err)
	}
	ksMust(t, []int{200}, token, http.MethodPatch, usersURL+userID, map[string]any{"user": map[string]any{"enabled": false}})

	_, err = c.Refresh(t.Context(), s, id)
	if err == nil || !strings.Contains(err.Error(), "disabled") {
		t.Fatalf("want a disabled-user error, got %v", err)
	}
	// And a fresh login is refused cleanly.
	_, valid, err = c.Login(t.Context(), s, name, "pw-123")
	if err != nil || valid {
		t.Fatalf("login of disabled user: want (false, nil), got (%v, %v)", valid, err)
	}
}

// G9 + G8: roles through a Keystone group, roles inherited from a parent
// project (department -> team, see expandParentProjectRoles), and system
// roles all show up, with Keystone's effective mode.
func TestLive_EffectiveRoles(t *testing.T) {
	setupVariables(t)
	token, _ := getAdminToken(t, adminUser, adminPass)
	sfx := liveSuffix()

	name := "live_roles_" + sfx
	userID := createUser(t, token, "", name, "", "pw-123")
	defer deleteResource(t, token, userID, usersURL)

	roleName := "aurora-member-" + sfx
	roleID := liveCreateRole(t, token, roleName)

	// 1. Role on a project through a group.
	groupProject := liveCreateProject(t, token, "ml-team-"+sfx, testDomainID, "")
	groupID := createGroup(t, token, "live test", "ml-engineers-"+sfx)
	defer deleteResource(t, token, groupID, groupsURL)
	if err := addUserToGroup(t, token, groupID, userID); err != nil {
		t.Fatal(err)
	}
	ksMust(t, []int{204}, token, http.MethodPut,
		keystoneAdminURL+"/v3/projects/"+groupProject+"/groups/"+groupID+"/roles/"+roleID, nil)

	// 2. Role on a department, inherited to its team sub-project.
	dept := liveCreateProject(t, token, "dept-"+sfx, testDomainID, "")
	team := liveCreateProject(t, token, "team-"+sfx, testDomainID, dept)
	ksMust(t, []int{204}, token, http.MethodPut,
		keystoneAdminURL+"/v3/OS-INHERIT/projects/"+dept+"/users/"+userID+"/roles/"+roleID+"/inherited_to_projects", nil)

	// 3. System-scoped role (checks effective mode keeps system rows).
	systemStatus, systemBody := ksDo(t, token, http.MethodPut, keystoneAdminURL+"/v3/system/users/"+userID+"/roles/"+roleID, nil)
	haveSystem := systemStatus == http.StatusNoContent
	if !haveSystem {
		t.Logf("system role assignment not supported here (status %d: %s); skipping the system-role check", systemStatus, systemBody)
	} else {
		t.Cleanup(func() {
			ksDo(t, token, http.MethodDelete, keystoneAdminURL+"/v3/system/users/"+userID+"/roles/"+roleID, nil)
		})
	}

	// 4. System role through the group.
	groupSystemRole := "aurora-gsys-" + sfx
	groupSystemRoleID := liveCreateRole(t, token, groupSystemRole)
	if haveSystem {
		ksMust(t, []int{204}, token, http.MethodPut, keystoneAdminURL+"/v3/system/groups/"+groupID+"/roles/"+groupSystemRoleID, nil)
	}

	common := []string{
		"acme-p-" + groupProject + "-" + roleName, // via group
		keystoneGroupPrefix + testDomainID + "/ml-engineers-" + sfx,
	}
	if haveSystem {
		common = append(common, "acme-s-"+roleName, "acme-s-"+groupSystemRole)
	}
	deptGroup := "acme-p-" + dept + "-" + roleName
	teamGroup := "acme-p-" + team + "-" + roleName

	// Default: the department's inherited role is one group for the
	// department, as before. With expandParentProjectRoles it is one group
	// per sub-project (the team) and none for the department itself.
	for _, tc := range []struct {
		expand      bool
		want, avoid string
	}{
		{expand: false, want: deptGroup, avoid: teamGroup},
		{expand: true, want: teamGroup, avoid: deptGroup},
	} {
		c := liveConn()
		c.ExpandParentProjectRoles = tc.expand
		id, valid, err := c.Login(t.Context(), connector.Scopes{Groups: true}, name, "pw-123")
		if err != nil || !valid {
			t.Fatalf("expand=%v: login: valid=%v err=%v", tc.expand, valid, err)
		}
		t.Logf("expand=%v groups: %v", tc.expand, id.Groups)

		// Refresh gives the same labels.
		ref, err := c.Refresh(t.Context(), connector.Scopes{Groups: true}, id)
		if err != nil {
			t.Fatalf("expand=%v: refresh: %v", tc.expand, err)
		}
		for when, groups := range map[string][]string{"login": id.Groups, "refresh": ref.Groups} {
			for _, w := range append(slices.Clone(common), tc.want) {
				if !slices.Contains(groups, w) {
					t.Errorf("expand=%v %s: missing %q in %v", tc.expand, when, w, groups)
				}
			}
			if slices.Contains(groups, tc.avoid) {
				t.Errorf("expand=%v %s: unexpected %q in %v", tc.expand, when, tc.avoid, groups)
			}
		}
	}
}

// A role inherited from a domain stays one domain group (KAAP's RBAC binds to
// it, and per-project groups made tokens too large), instead of one group per
// project in the domain.
func TestLive_DomainInheritedRoleIsOneDomainGroup(t *testing.T) {
	setupVariables(t)
	token, _ := getAdminToken(t, adminUser, adminPass)
	sfx := liveSuffix()

	name := "live_dominherit_" + sfx
	userID := createUser(t, token, "", name, "", "pw-123")
	defer deleteResource(t, token, userID, usersURL)

	roleName := "aurora-orgadmin-" + sfx
	roleID := liveCreateRole(t, token, roleName)
	p1 := liveCreateProject(t, token, "cust-p1-"+sfx, testDomainID, "")
	p2 := liveCreateProject(t, token, "cust-p2-"+sfx, testDomainID, "")

	ksMust(t, []int{204}, token, http.MethodPut,
		keystoneAdminURL+"/v3/OS-INHERIT/domains/"+testDomainID+"/users/"+userID+"/roles/"+roleID+"/inherited_to_projects", nil)

	c := liveConn()
	id, valid, err := c.Login(t.Context(), connector.Scopes{Groups: true}, name, "pw-123")
	if err != nil || !valid {
		t.Fatalf("login: valid=%v err=%v", valid, err)
	}
	t.Logf("groups: %v", id.Groups)

	if want := "acme-d-" + testDomainID + "-" + roleName; !slices.Contains(id.Groups, want) {
		t.Errorf("missing domain group %q in %v", want, id.Groups)
	}
	for _, p := range []string{p1, p2} {
		if g := "acme-p-" + p + "-" + roleName; slices.Contains(id.Groups, g) {
			t.Errorf("domain-inherited role must not expand to project group %q: %v", g, id.Groups)
		}
	}
}
