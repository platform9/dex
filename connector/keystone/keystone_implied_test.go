package keystone

import (
	"log/slog"
	"net/http/httptest"
	"strings"
	"testing"
)

// Keystone's effective mode adds one row per implied role (PCD: admin implies
// manager, member, reader and the load-balancer roles). Each such row has a
// links.prior_role. Only the roles actually assigned may become groups, or a
// single admin role turns into six groups per project.
func TestGetAllGroupsForUser_ImpliedRolesDropped(t *testing.T) {
	fk := newFakeKeystone(t)
	const kURL = "http://keystone/v3"
	fk.userAssignments["u1"] = `{"role_assignments": [
		{"scope": {"project": {"id": "cf93"}}, "user": {"id": "u1"}, "role": {"id": "r-admin", "name": "admin"},
		 "links": {"assignment": "` + kURL + `/projects/cf93/users/u1/roles/r-admin"}},
		{"scope": {"project": {"id": "cf93"}}, "user": {"id": "u1"}, "role": {"id": "r-manager", "name": "manager"},
		 "links": {"assignment": "` + kURL + `/projects/cf93/users/u1/roles/r-admin", "prior_role": "` + kURL + `/roles/r-manager/implies/r-admin"}},
		{"scope": {"project": {"id": "cf93"}}, "user": {"id": "u1"}, "role": {"id": "r-member", "name": "member"},
		 "links": {"assignment": "` + kURL + `/projects/cf93/users/u1/roles/r-admin", "prior_role": "` + kURL + `/roles/r-member/implies/r-manager"}},
		{"scope": {"project": {"id": "cf93"}}, "user": {"id": "u1"}, "role": {"id": "r-reader", "name": "reader"},
		 "links": {"assignment": "` + kURL + `/projects/cf93/users/u1/roles/r-admin", "prior_role": "` + kURL + `/roles/r-reader/implies/r-member"}},
		{"scope": {"project": {"id": "cf93"}}, "user": {"id": "u1"}, "role": {"id": "r-lbm", "name": "load-balancer_member"},
		 "links": {"assignment": "` + kURL + `/projects/cf93/users/u1/roles/r-admin", "prior_role": "` + kURL + `/roles/r-lbm/implies/r-member"}},
		{"scope": {"project": {"id": "cf93"}}, "user": {"id": "u1"}, "role": {"id": "r-lbo", "name": "load-balancer_observer"},
		 "links": {"assignment": "` + kURL + `/projects/cf93/users/u1/roles/r-admin", "prior_role": "` + kURL + `/roles/r-lbo/implies/r-reader"}}
	]}`
	fk.systemAssignments = `{"role_assignments": [
		{"scope": {"system": {"all": true}}, "user": {"id": "u1"}, "role": {"id": "r-admin", "name": "admin"}}
	]}`
	ts := httptest.NewServer(fk)
	defer ts.Close()

	info := &tokenInfo{User: userKeystone{ID: "u1"}}
	groups, err := getAllGroupsForUser(t.Context(), ts.Client(), ts.URL, "tok", "pcd", "", false, info, slog.New(slog.NewTextHandler(testDiscard{}, nil)))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"pcd-p-cf93-admin", "pcd-s-admin"}
	if strings.Join(groups, ",") != strings.Join(want, ",") {
		t.Fatalf("got %v, want %v", groups, want)
	}
}

// A role the user holds directly is kept even when another role they hold
// also implies it, as the non-effective listing did.
func TestGetAllGroupsForUser_DirectRoleKeptWhenAlsoImplied(t *testing.T) {
	fk := newFakeKeystone(t)
	fk.userAssignments["u1"] = `{"role_assignments": [
		{"scope": {"project": {"id": "p1"}}, "user": {"id": "u1"}, "role": {"id": "r-admin", "name": "admin"},
		 "links": {"assignment": "http://k/v3/projects/p1/users/u1/roles/r-admin"}},
		{"scope": {"project": {"id": "p1"}}, "user": {"id": "u1"}, "role": {"id": "r-member", "name": "member"},
		 "links": {"assignment": "http://k/v3/projects/p1/users/u1/roles/r-member"}},
		{"scope": {"project": {"id": "p1"}}, "user": {"id": "u1"}, "role": {"id": "r-member", "name": "member"},
		 "links": {"assignment": "http://k/v3/projects/p1/users/u1/roles/r-admin", "prior_role": "http://k/v3/roles/r-member/implies/r-admin"}}
	]}`
	ts := httptest.NewServer(fk)
	defer ts.Close()

	info := &tokenInfo{User: userKeystone{ID: "u1"}}
	groups, err := getAllGroupsForUser(t.Context(), ts.Client(), ts.URL, "tok", "acme", "", false, info, slog.New(slog.NewTextHandler(testDiscard{}, nil)))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"acme-p-p1-admin", "acme-p-p1-member"}
	if strings.Join(groups, ",") != strings.Join(want, ",") {
		t.Fatalf("got %v, want %v", groups, want)
	}
}

// Implied rows of a role inherited from a domain are dropped too, so the
// domain role still gives exactly one domain group.
func TestGetAllGroupsForUser_ImpliedRolesOfDomainInheritedRoleDropped(t *testing.T) {
	fk := newFakeKeystone(t)
	const inh = "http://k/v3/OS-INHERIT/domains/d1/users/u1/roles/r-admin/inherited_to_projects"
	fk.userAssignments["u1"] = `{"role_assignments": [
		{"scope": {"project": {"id": "p1", "domain": {"id": "d1"}}}, "user": {"id": "u1"}, "role": {"id": "r-admin", "name": "admin"},
		 "links": {"assignment": "` + inh + `"}},
		{"scope": {"project": {"id": "p2", "domain": {"id": "d1"}}}, "user": {"id": "u1"}, "role": {"id": "r-admin", "name": "admin"},
		 "links": {"assignment": "` + inh + `"}},
		{"scope": {"project": {"id": "p1", "domain": {"id": "d1"}}}, "user": {"id": "u1"}, "role": {"id": "r-member", "name": "member"},
		 "links": {"assignment": "` + inh + `", "prior_role": "http://k/v3/roles/r-member/implies/r-admin"}},
		{"scope": {"project": {"id": "p2", "domain": {"id": "d1"}}}, "user": {"id": "u1"}, "role": {"id": "r-member", "name": "member"},
		 "links": {"assignment": "` + inh + `", "prior_role": "http://k/v3/roles/r-member/implies/r-admin"}}
	]}`
	ts := httptest.NewServer(fk)
	defer ts.Close()

	info := &tokenInfo{User: userKeystone{ID: "u1"}}
	groups, err := getAllGroupsForUser(t.Context(), ts.Client(), ts.URL, "tok", "acme", "", false, info, slog.New(slog.NewTextHandler(testDiscard{}, nil)))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"acme-d-d1-admin"}
	if strings.Join(groups, ",") != strings.Join(want, ",") {
		t.Fatalf("got %v, want %v", groups, want)
	}
}
