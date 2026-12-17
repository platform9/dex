// Package keystone provides authentication strategy using Keystone.
package keystone

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"

	"github.com/dexidp/dex/connector"
)

type conn struct {
	Domain        domainKeystone
	Host          string
	AdminUsername string
	AdminPassword string
	client        *http.Client
	Logger        *slog.Logger
	CustomerName  string

	// UserDomainID is the end-user login domain when the request names
	// none. Empty means defaultUserDomainID.
	UserDomainID string
	// AllowDomainInUsername enables "name@domain" sign-in.
	AllowDomainInUsername bool
	// SystemScope makes the service account ask for a system-scoped token.
	SystemScope bool
	// DomainField shows a "Domain" field on the web login page.
	DomainField bool
	// HomeDomainGroup adds <customerName>-u-<domainID> to the groups.
	HomeDomainGroup bool
	// ExpandParentProjectRoles: see Config.ExpandParentProjectRoles.
	ExpandParentProjectRoles bool
}

// errUnknownDomain means the login form named a domain that doesn't exist
// or is disabled. Login treats it as a failed sign-in.
var errUnknownDomain = errors.New("keystone: unknown or disabled domain")

const serviceAccountScopeSystem = "system"

// parseServiceAccountScope checks the serviceAccountScope setting and
// reports whether it asks for a system-scoped token.
func parseServiceAccountScope(v string) (bool, error) {
	switch v {
	case "":
		return false, nil
	case serviceAccountScopeSystem:
		return true, nil
	default:
		return false, fmt.Errorf("keystone: serviceAccountScope must be empty or %q, got %q", serviceAccountScopeSystem, v)
	}
}

var (
	_ connector.PasswordConnector    = &conn{}
	_ connector.RefreshConnector     = &conn{}
	_ connector.DomainFieldConnector = &conn{}
)

// errInvalidCredentials is returned by Keystone calls that were rejected
// because the user's password or token is wrong or expired (HTTP 401/404),
// as opposed to Keystone being unreachable or misconfigured.
var errInvalidCredentials = errors.New("keystone: invalid credentials")

// errSystemRolesForbidden is returned when the service account may not list
// system-scoped role assignments. That call was added only because
// Keystone's effective mode leaves system roles out; a deployment whose
// policy forbids it must still be able to sign users in, just without
// system-role groups.
var errSystemRolesForbidden = errors.New("keystone: listing system role assignments is forbidden")

// Open returns an authentication strategy using Keystone.
func (c *Config) Open(id string, logger *slog.Logger) (connector.Connector, error) {
	systemScope, err := parseServiceAccountScope(c.ServiceAccountScope)
	if err != nil {
		return nil, err
	}
	domain := domainKeystone{
		Name: c.Domain,
	}
	tlsConfig := &tls.Config{
		InsecureSkipVerify: c.InsecureSkipVerify, // #nosec G402 -- admin-configured opt-in, documented as insecure
	}
	if c.RootCA != "" || c.RootCAData != "" {
		pool, err := loadRootCAs(c.RootCA, c.RootCAData)
		if err != nil {
			return nil, err
		}
		tlsConfig.RootCAs = pool
	}
	tr := &http.Transport{
		Proxy:           http.ProxyFromEnvironment,
		TLSClientConfig: tlsConfig,
	}
	client := &http.Client{Transport: tr}
	return &conn{
		Domain:                domain,
		Host:                  c.Host,
		AdminUsername:         c.AdminUsername,
		AdminPassword:         c.AdminPassword,
		Logger:                logger.With(slog.Group("connector", "type", "keystone", "id", id)),
		client:                client,
		CustomerName:          c.CustomerName,
		UserDomainID:          c.UserDomainID,
		AllowDomainInUsername: c.AllowDomainInUsername,
		SystemScope:           systemScope,
		DomainField:           c.ShowDomainField,
		HomeDomainGroup:       c.HomeDomainGroup,

		ExpandParentProjectRoles: c.ExpandParentProjectRoles,
	}, nil
}

// loadRootCAs returns the system trust store plus the PEM certificates in
// the file at path and in data. Either may be empty, not both.
func loadRootCAs(path, data string) (*x509.CertPool, error) {
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	if path != "" {
		pem, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("keystone: read rootCA %q: %w", path, err)
		}
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("keystone: rootCA %q contains no PEM certificates", path)
		}
	}
	if data != "" && !pool.AppendCertsFromPEM([]byte(data)) {
		return nil, fmt.Errorf("keystone: rootCAData contains no PEM certificates")
	}
	return pool, nil
}

func (p *conn) Close() error { return nil }

func (p *conn) Login(ctx context.Context, scopes connector.Scopes, username, password string) (identity connector.Identity, validPassword bool, err error) {
	// The service-account token is needed for "name@domain" lookups and for
	// groups; fetch it at most once per login.
	var adminToken string
	getAdminToken := func() (string, error) {
		if adminToken != "" {
			return adminToken, nil
		}
		t, err := getServiceAccountToken(ctx, p.client, p.Host, p.AdminUsername, p.AdminPassword, p.Domain, p.SystemScope)
		if err != nil {
			p.Logger.Error("failed to obtain admin token", "error", err)
			return "", err
		}
		adminToken = t
		return t, nil
	}

	var token string
	var tokenInfo *tokenInfo
	if username == "" || username == "_TOKEN_" {
		token = password
		tokenInfo, err = getTokenInfo(ctx, p.client, p.Host, token, p.Logger)
		if errors.Is(err, errInvalidCredentials) {
			// Expired or bogus token: a refusal, not a server error.
			return connector.Identity{}, false, nil
		}
		if err != nil {
			return connector.Identity{}, false, err
		}
	} else {
		loginName, domain, err := p.resolveUserDomain(ctx, username, scopes, getAdminToken)
		if errors.Is(err, errUnknownDomain) {
			p.Logger.Info("login with unknown or disabled domain", "domain", scopes.Domain)
			return identity, false, nil
		}
		if err != nil {
			return identity, false, err
		}
		token, tokenInfo, err = p.authenticate(ctx, loginName, password, domain, scopes.MFACode)
		if err != nil || tokenInfo == nil {
			return identity, false, err
		}
	}
	if scopes.Groups {
		p.Logger.Debug("groups scope requested, fetching groups")
		adminToken, err := getAdminToken()
		if err != nil {
			return identity, false, err
		}
		identity.Groups, err = getAllGroupsForUser(ctx, p.client, p.Host, adminToken, p.CustomerName, scopes.ProjectID, p.ExpandParentProjectRoles, tokenInfo, p.Logger)
		if err != nil {
			return connector.Identity{}, false, err
		}
		identity.Groups = p.withHomeDomainGroup(identity.Groups, tokenInfo.User.Domain.ID)
	}
	identity.Username = tokenInfo.User.Name
	identity.UserID = tokenInfo.User.ID

	user, err := getUser(ctx, p.client, p.Host, tokenInfo.User.ID, token)
	if err != nil {
		return identity, false, err
	}
	if user == nil {
		return identity, false, fmt.Errorf("keystone: user %q not found after login", tokenInfo.User.ID)
	}
	if user.User.Email != "" {
		identity.Email = user.User.Email
		identity.EmailVerified = true
	}

	data := connectorData{}
	if tokenInfo.User.OSFederation != nil {
		// SSO groups live only in the federated token, so keep it for
		// refresh. Password users are refreshed with the service account.
		data.Token = token
		data.Federated = true
	}
	connData, err := json.Marshal(data)
	if err != nil {
		p.Logger.Error("failed to marshal connector data", "error", err)
		return identity, false, err
	}
	identity.ConnectorData = connData

	return identity, true, nil
}

// ShowDomainField implements connector.DomainFieldConnector.
func (p *conn) ShowDomainField() bool { return p.DomainField }

func (p *conn) Prompt() string {
	if p.AllowDomainInUsername {
		return "Username (or username@domain)"
	}
	return "Username"
}

func (p *conn) Refresh(
	ctx context.Context, scopes connector.Scopes, identity connector.Identity,
) (connector.Identity, error) {
	token, err := getServiceAccountToken(ctx, p.client, p.Host, p.AdminUsername, p.AdminPassword, p.Domain, p.SystemScope)
	if err != nil {
		p.Logger.Error("failed to obtain admin token", "error", err)
		return identity, err
	}

	user, err := getUser(ctx, p.client, p.Host, identity.UserID, token)
	if err != nil {
		return identity, err
	}
	if user == nil {
		p.Logger.Error("user does not exist", "userID", identity.UserID)
		return identity, fmt.Errorf("keystone: user %q does not exist", identity.UserID)
	}
	if user.User.Enabled != nil && !*user.User.Enabled {
		p.Logger.Info("user is disabled", "userID", identity.UserID)
		return identity, fmt.Errorf("keystone: user %q is disabled", identity.UserID)
	}

	tokenInfo := &tokenInfo{
		User: userKeystone{
			Name: identity.Username,
			ID:   identity.UserID,
		},
	}
	var data connectorData
	if len(identity.ConnectorData) > 0 {
		if err := json.Unmarshal(identity.ConnectorData, &data); err != nil {
			p.Logger.Error("failed to unmarshal connector data", "error", err)
			return identity, err
		}
	}
	// A stored token carries things like SSO groups which are not present
	// elsewhere, so use it while it is still valid.
	if len(data.Token) > 0 {
		storedInfo, err := getTokenInfo(ctx, p.client, p.Host, data.Token, p.Logger)
		switch {
		case err == nil:
			tokenInfo = storedInfo
		case data.Federated:
			// Without the token the SSO groups are unknown; refreshing with
			// fewer groups would silently drop access, so ask for sign-in.
			return identity, fmt.Errorf("keystone: federated session for %q expired, sign in again: %w", identity.UserID, err)
		default:
			// Session from before tokens stopped being stored for password
			// users: carry on with the service account.
			p.Logger.Debug("stored keystone token unusable, refreshing with service account", "userID", identity.UserID, "error", err)
		}
	}

	if scopes.Groups {
		var err error
		identity.Groups, err = getAllGroupsForUser(ctx, p.client, p.Host, token, p.CustomerName, scopes.ProjectID, p.ExpandParentProjectRoles, tokenInfo, p.Logger)
		if err != nil {
			return identity, err
		}
		identity.Groups = p.withHomeDomainGroup(identity.Groups, user.User.DomainID)
	}
	return identity, nil
}

// withHomeDomainGroup appends <customerName>-u-<domainID> when
// HomeDomainGroup is on (G11).
func (p *conn) withHomeDomainGroup(groups []string, domainID string) []string {
	if !p.HomeDomainGroup || domainID == "" {
		return groups
	}
	return append(groups, p.CustomerName+"-u-"+domainID)
}

// defaultUserDomainID is the domain an end user logs into when the request
// has no domain_id and Config.UserDomainID is unset. Distinct from
// Config.Domain, which is the admin service account's domain (see
// getAdminTokenUnscoped).
const defaultUserDomainID = "default"

func (p *conn) userDomainID() string {
	if p.UserDomainID != "" {
		return p.UserDomainID
	}
	return defaultUserDomainID
}

// resolveUserDomain returns the Keystone user name and domain to sign in
// with. Precedence: the request's domain_id scope, then the login page's
// domain field (errUnknownDomain if it names no enabled domain), then "name@domain" (only
// with AllowDomainInUsername, and only if domain is a real Keystone domain),
// then the configured user domain.
func (p *conn) resolveUserDomain(ctx context.Context, username string, scopes connector.Scopes, getAdminToken func() (string, error)) (string, domainKeystone, error) {
	if scopes.DomainID != "" {
		return username, domainKeystone{ID: scopes.DomainID}, nil
	}
	if scopes.Domain != "" {
		adminToken, err := getAdminToken()
		if err != nil {
			return "", domainKeystone{}, err
		}
		domainID, found, err := findDomain(ctx, p.client, p.Host, adminToken, scopes.Domain)
		if err != nil {
			return "", domainKeystone{}, err
		}
		if !found {
			return "", domainKeystone{}, errUnknownDomain
		}
		return username, domainKeystone{ID: domainID}, nil
	}
	if p.AllowDomainInUsername {
		if i := strings.LastIndex(username, "@"); i > 0 && i < len(username)-1 {
			name, domainRef := username[:i], username[i+1:]
			adminToken, err := getAdminToken()
			if err != nil {
				return "", domainKeystone{}, err
			}
			domainID, found, err := findDomain(ctx, p.client, p.Host, adminToken, domainRef)
			if err != nil {
				return "", domainKeystone{}, err
			}
			if found {
				return name, domainKeystone{ID: domainID}, nil
			}
			// Not a domain: an email-style username in the default domain.
		}
	}
	return username, domainKeystone{ID: p.userDomainID()}, nil
}

// findDomain looks a domain up by name, then by ID. found is false if
// neither matches an enabled domain.
func findDomain(ctx context.Context, client *http.Client, baseURL, token, ref string) (id string, found bool, err error) {
	domainsURL, err := url.JoinPath(baseURL, "v3", "domains")
	if err != nil {
		return "", false, err
	}
	var byName keystoneDomainsResponse
	status, err := getJSON(ctx, client, domainsURL+"?"+url.Values{"name": {ref}}.Encode(), token, &byName)
	if err != nil {
		return "", false, err
	}
	if status != http.StatusOK {
		return "", false, fmt.Errorf("keystone: list domains: unexpected status %d (does the service account have permission?)", status)
	}
	for _, d := range byName.Domains {
		if d.Enabled {
			return d.ID, true, nil
		}
	}

	domainURL, err := url.JoinPath(baseURL, "v3", "domains", ref)
	if err != nil {
		return "", false, err
	}
	var byID keystoneDomainResponse
	status, err = getJSON(ctx, client, domainURL, token, &byID)
	if err != nil {
		return "", false, err
	}
	switch status {
	case http.StatusOK:
		return byID.Domain.ID, byID.Domain.Enabled, nil
	case http.StatusNotFound:
		return "", false, nil
	default:
		return "", false, fmt.Errorf("keystone: get domain: unexpected status %d (does the service account have permission?)", status)
	}
}

// authenticate signs the user in to Keystone. A rejected password returns
// ("", nil, nil) so Dex shows "invalid username or password" instead of a
// server error. If Keystone asks for a second factor, it returns
// connector.ErrMFARequired so Dex can ask for the code.
func (p *conn) authenticate(ctx context.Context, username, pass string, domain domainKeystone, mfaCode string) (string, *tokenInfo, error) {
	authIdentity := identity{
		Methods: []string{"password"},
		Password: password{
			User: user{
				Name:     username,
				Domain:   domain,
				Password: pass,
			},
		},
	}
	if mfaCode != "" {
		authIdentity.Methods = append(authIdentity.Methods, "totp")
		authIdentity.Totp = &totp{
			User: totpUser{
				Name:     username,
				Domain:   domain,
				Passcode: mfaCode,
			},
		}
	}
	jsonData := loginRequestData{
		auth: auth{
			Identity: authIdentity,
		},
	}
	jsonValue, err := json.Marshal(jsonData)
	if err != nil {
		return "", nil, err
	}

	// Build auth token URL preserving any base path in p.Host (e.g., /keystone)
	authTokenURL, err := url.JoinPath(p.Host, "v3", "auth", "tokens")
	if err != nil {
		return "", nil, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, authTokenURL, bytes.NewBuffer(jsonValue))
	if err != nil {
		return "", nil, err
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := p.client.Do(req)
	if err != nil {
		p.Logger.Error("keystone authentication request failed", "error", err)
		return "", nil, fmt.Errorf("keystone login: request failed: %w", err)
	}
	defer resp.Body.Close()

	switch {
	case resp.StatusCode == http.StatusUnauthorized:
		// Wrong password, unknown user, or a disabled/locked account; Keystone
		// doesn't say which. An auth receipt means a second factor is needed.
		if resp.Header.Get("Openstack-Auth-Receipt") == "" {
			p.Logger.Info("keystone rejected credentials", "domainID", domain.ID)
			return "", nil, nil
		}
		var receipt struct {
			RequiredAuthMethods [][]string `json:"required_auth_methods"`
		}
		_ = json.NewDecoder(resp.Body).Decode(&receipt)
		p.Logger.Warn("keystone login needs more auth methods", "user", username, "requiredAuthMethods", receipt.RequiredAuthMethods)
		return "", nil, connector.ErrMFARequired
	case resp.StatusCode/100 != 2:
		// Keep the Keystone URL out of the error: it is shown to the user.
		p.Logger.Error("keystone login failed", "statusCode", resp.StatusCode, "url", authTokenURL)
		return "", nil, fmt.Errorf("keystone login: unexpected status %d", resp.StatusCode)
	case resp.StatusCode != http.StatusCreated:
		return "", nil, nil
	}
	token := resp.Header.Get("X-Subject-Token")
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", nil, err
	}
	tokenResp := &tokenResponse{}
	err = json.Unmarshal(data, tokenResp)
	if err != nil {
		p.Logger.Error("invalid token response", "error", err)
		return "", nil, err
	}
	return token, &tokenResp.Token, nil
}

// getAdminTokenUnscoped authenticates the connector's admin service
// account. adminDomain is that account's domain (Config.Domain).
func getAdminTokenUnscoped(ctx context.Context, client *http.Client, baseURL, adminUsername, adminPassword string, adminDomain domainKeystone) (string, error) {
	return getServiceAccountToken(ctx, client, baseURL, adminUsername, adminPassword, adminDomain, false)
}

// getServiceAccountToken authenticates the service account, with a system-scoped
// token when useSystemScope is set (serviceAccountScope: system).
func getServiceAccountToken(ctx context.Context, client *http.Client, baseURL, adminUsername, adminPassword string, adminDomain domainKeystone, useSystemScope bool) (string, error) {
	jsonData := loginRequestData{
		auth: auth{
			Identity: identity{
				Methods: []string{"password"},
				Password: password{
					User: user{
						Name:     adminUsername,
						Domain:   adminDomain,
						Password: adminPassword,
					},
				},
			},
		},
	}
	if useSystemScope {
		jsonData.Scope = &authScope{System: &systemScope{All: true}}
	}
	jsonValue, err := json.Marshal(jsonData)
	if err != nil {
		return "", err
	}
	// https://developer.openstack.org/api-ref/identity/v3/#password-authentication-with-unscoped-authorization
	authTokenURL, err := url.JoinPath(baseURL, "v3", "auth", "tokens")
	if err != nil {
		return "", err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, authTokenURL, bytes.NewBuffer(jsonValue))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("keystone: error %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return "", fmt.Errorf("keystone: service account login failed: status %d", resp.StatusCode)
	}
	if resp.StatusCode != http.StatusCreated {
		return "", nil
	}
	return resp.Header.Get("X-Subject-Token"), nil
}

// getJSON GETs u with the given token and decodes a 200 body into out. It
// returns the status code; callers decide what a non-200 means.
func getJSON(ctx context.Context, client *http.Client, u, token string, out any) (int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return 0, err
	}
	req.Header.Set("X-Auth-Token", token)
	resp, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, resp.Body)
		return resp.StatusCode, nil
	}
	if err := json.NewDecoder(resp.Body).Decode(out); err != nil {
		return resp.StatusCode, fmt.Errorf("keystone: decode %s: %w", req.URL.Path, err)
	}
	return resp.StatusCode, nil
}

// statusError explains a non-200 answer from a Keystone list call. A 403
// almost always means the service account lacks a permission, and must not
// be mistaken for "the user has no groups".
func statusError(what string, status int) error {
	if status == http.StatusForbidden || status == http.StatusUnauthorized {
		return fmt.Errorf("keystone: %s: status %d (check the service account's Keystone permissions)", what, status)
	}
	return fmt.Errorf("keystone: %s: unexpected status %d", what, status)
}

// getAllKeystoneGroups returns all groups in keystone
func getAllKeystoneGroups(ctx context.Context, client *http.Client, baseURL, token string) ([]keystoneGroup, error) {
	// https://docs.openstack.org/api-ref/identity/v3/?expanded=list-groups-detail#list-groups
	groupsURL, err := url.JoinPath(baseURL, "v3", "groups")
	if err != nil {
		return nil, err
	}
	var groupsResp groupsResponse
	status, err := getJSON(ctx, client, groupsURL, token, &groupsResp)
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, statusError("list groups", status)
	}
	return groupsResp.Groups, nil
}

// getUserLocalGroups returns local groups for a user
func getUserLocalGroups(ctx context.Context, client *http.Client, baseURL, userID, token string) ([]keystoneGroup, error) {
	// https://developer.openstack.org/api-ref/identity/v3/#list-groups-to-which-a-user-belongs
	groupsURL, err := url.JoinPath(baseURL, "v3", "users", userID, "groups")
	if err != nil {
		return nil, err
	}
	var groupsResp groupsResponse
	status, err := getJSON(ctx, client, groupsURL, token, &groupsResp)
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, statusError("list user groups", status)
	}
	return groupsResp.Groups, nil
}

// getRoleAssignments returns role assignments for a user or group. If
// opts.projectID is set, results are limited to that project's rows plus
// all domain-/system-scoped rows.
//
// User lookups use Keystone's "effective" mode, which in one call also
// returns roles the user gets through Keystone group membership and roles
// inherited onto projects (OS-INHERIT, from a domain or a parent project),
// each as a plain project/domain row. Rows inherited from a domain are folded
// back into one domain row (see collapseDomainInherited), and rows inherited
// from a parent project into one row for that parent unless
// opts.expandParentProjectRoles is set (see collapseParentInherited), so
// both give the same groups as the non-effective listing did. Effective mode
// also adds a row for every implied role; those are dropped (see
// dropImpliedRoles). Keystone rejects "effective" together
// with group.id, so group lookups (used for SSO groups, which Keystone
// can't expand) stay direct-only.
func getRoleAssignments(ctx context.Context, client *http.Client, baseURL, token string, opts getRoleAssignmentsOptions, logger *slog.Logger) ([]roleAssignment, error) {
	endpoint, err := url.JoinPath(baseURL, "v3", "role_assignments")
	if err != nil {
		return nil, err
	}
	switch {
	case len(opts.userID) > 0:
		endpoint += "?effective&include_names&" + url.Values{"user.id": {opts.userID}}.Encode()
	case len(opts.groupID) > 0:
		endpoint += "?include_names&" + url.Values{"group.id": {opts.groupID}}.Encode()
	}

	// https://docs.openstack.org/api-ref/identity/v3/?expanded=validate-and-show-information-for-token-detail,list-role-assignments-detail#list-role-assignments
	roleAssignmentResp := struct {
		RoleAssignments []roleAssignment `json:"role_assignments"`
	}{}
	status, err := getJSON(ctx, client, endpoint, token, &roleAssignmentResp)
	if err != nil {
		logger.Error("failed to fetch role assignments", "error", err)
		return nil, err
	}
	if status != http.StatusOK {
		return nil, statusError("list role assignments", status)
	}

	assignments := roleAssignmentResp.RoleAssignments
	if len(opts.userID) > 0 {
		assignments = dropImpliedRoles(assignments)
		assignments = collapseDomainInherited(assignments)
		if !opts.expandParentProjectRoles {
			assignments = collapseParentInherited(assignments)
		}
	}
	if opts.projectID == "" {
		return assignments, nil
	}
	return filterByProject(assignments, opts.projectID), nil
}

// dropImpliedRoles removes the rows effective mode adds for implied roles
// (Keystone role inference rules; in PCD admin implies manager, member,
// reader and the load-balancer roles). Keystone marks them with
// links.prior_role. Only the roles actually assigned become groups, as with
// the non-effective listing; otherwise one admin role would give six groups
// per project and bloat the token. A role that is assigned directly and is
// also implied keeps its own row.
func dropImpliedRoles(assignments []roleAssignment) []roleAssignment {
	out := make([]roleAssignment, 0, len(assignments))
	for _, ra := range assignments {
		if ra.Links.PriorRole != "" {
			continue
		}
		out = append(out, ra)
	}
	return out
}

// collapseDomainInherited turns effective-mode rows that come from a role
// inherited from a domain (one row per project in that domain) back into a
// single domain-scoped row, so they produce one <customer>-d-<domainID>-<role>
// group, as the non-effective listing always did. Expanding them would put
// one group per project in the token, which is what made tokens too large
// before, and would drop the domain group that RBAC binds to. Roles inherited
// from a parent project are handled by collapseParentInherited.
func collapseDomainInherited(assignments []roleAssignment) []roleAssignment {
	out := make([]roleAssignment, 0, len(assignments))
	seen := make(map[string]struct{})
	for _, ra := range assignments {
		domainID, ok := inheritedFromDomain(ra)
		if !ok || ra.Scope.Project == nil {
			out = append(out, ra)
			continue
		}
		key := domainID + "\x00" + ra.Role.ID + "\x00" + ra.Role.Name
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		domain := namedIdentifier{ID: domainID}
		if ra.Scope.Project.Domain.ID == domainID {
			domain.Name = ra.Scope.Project.Domain.Name
		}
		ra.Scope.Project = nil
		ra.Scope.Domain = &domain
		out = append(out, ra)
	}
	return out
}

// collapseParentInherited turns effective-mode rows that come from a role
// inherited from a parent project (one row per sub-project) back into a
// single row for the parent project, so they give one
// <customer>-p-<parentID>-<role> group, as the non-effective listing always
// did. Sub-projects are always in their parent's domain. The parent's name
// isn't in the row; groups use only the ID.
func collapseParentInherited(assignments []roleAssignment) []roleAssignment {
	out := make([]roleAssignment, 0, len(assignments))
	seen := make(map[string]struct{})
	for _, ra := range assignments {
		parentID, ok := inheritedFromProject(ra)
		if !ok || ra.Scope.Project == nil {
			out = append(out, ra)
			continue
		}
		key := parentID + "\x00" + ra.Role.ID + "\x00" + ra.Role.Name
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		ra.Scope.Project = &projectScope{ID: parentID, Domain: ra.Scope.Project.Domain}
		out = append(out, ra)
	}
	return out
}

// inheritedFromProject returns the parent project an effective
// role-assignment row was inherited from, read from its links.assignment URL
// (.../OS-INHERIT/projects/<projectID>/{users|groups}/.../inherited_to_projects).
func inheritedFromProject(ra roleAssignment) (string, bool) {
	const marker = "/OS-INHERIT/projects/"
	_, rest, found := strings.Cut(ra.Links.Assignment, marker)
	if !found {
		return "", false
	}
	projectID, _, _ := strings.Cut(rest, "/")
	return projectID, projectID != ""
}

// inheritedFromDomain returns the domain an effective role-assignment row was
// inherited from, read from its links.assignment URL
// (.../OS-INHERIT/domains/<domainID>/{users|groups}/.../inherited_to_projects).
func inheritedFromDomain(ra roleAssignment) (string, bool) {
	const marker = "/OS-INHERIT/domains/"
	_, rest, found := strings.Cut(ra.Links.Assignment, marker)
	if !found {
		return "", false
	}
	domainID, _, _ := strings.Cut(rest, "/")
	return domainID, domainID != ""
}

// getSystemRoleAssignments returns the system-scoped role assignments held
// by userID directly or by any of groupIDs. Keystone's effective mode leaves
// system assignments out (checked on Keystone 14/Rocky), so they are listed
// separately: one call for all of them (there are usually few), filtered
// here, rather than one call per group.
func getSystemRoleAssignments(ctx context.Context, client *http.Client, baseURL, token, userID string, groupIDs []string) ([]roleAssignment, error) {
	endpoint, err := url.JoinPath(baseURL, "v3", "role_assignments")
	if err != nil {
		return nil, err
	}
	resp := struct {
		RoleAssignments []roleAssignment `json:"role_assignments"`
	}{}
	status, err := getJSON(ctx, client, endpoint+"?include_names&scope.system=all", token, &resp)
	if err != nil {
		return nil, err
	}
	if status == http.StatusForbidden {
		return nil, fmt.Errorf("%w (status %d)", errSystemRolesForbidden, status)
	}
	if status != http.StatusOK {
		return nil, statusError("list system role assignments", status)
	}
	out := make([]roleAssignment, 0, len(resp.RoleAssignments))
	for _, ra := range resp.RoleAssignments {
		if ra.Scope.System == nil {
			continue
		}
		if (ra.User.ID != "" && ra.User.ID == userID) || (ra.Group.ID != "" && slices.Contains(groupIDs, ra.Group.ID)) {
			out = append(out, ra)
		}
	}
	return out, nil
}

// getUser returns the user, or (nil, nil) if Keystone says it doesn't exist.
func getUser(ctx context.Context, client *http.Client, baseURL, userID, token string) (*userResponse, error) {
	// https://developer.openstack.org/api-ref/identity/v3/#show-user-details
	userURL, err := url.JoinPath(baseURL, "v3", "users", userID)
	if err != nil {
		return nil, err
	}
	user := userResponse{}
	status, err := getJSON(ctx, client, userURL, token, &user)
	if err != nil {
		return nil, err
	}
	switch status {
	case http.StatusOK:
		return &user, nil
	case http.StatusNotFound:
		return nil, nil
	default:
		return nil, statusError("get user", status)
	}
}

// projectExists reports whether projectID names a real Keystone project.
func projectExists(ctx context.Context, client *http.Client, baseURL, token, projectID string) (bool, error) {
	projectURL, err := url.JoinPath(baseURL, "v3", "projects", projectID)
	if err != nil {
		return false, err
	}
	req, err := http.NewRequest(http.MethodGet, projectURL, nil)
	if err != nil {
		return false, err
	}
	req.Header.Set("X-Auth-Token", token)
	req = req.WithContext(ctx)
	resp, err := client.Do(req)
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()

	switch resp.StatusCode {
	case http.StatusOK:
		return true, nil
	case http.StatusNotFound:
		return false, nil
	default:
		return false, fmt.Errorf("keystone: unexpected status %d checking project %q", resp.StatusCode, projectID)
	}
}

// getAllGroupsForUser returns all groups for a user (local groups + SSO groups + role groups).
// Local and SSO groups are emitted as keystoneGroupClaim names so they can
// never collide with the role groups RBAC is bound to.
// If projectID is set but doesn't name a real Keystone project (e.g. a
// typo), returns an error instead of silently succeeding with only
// domain-/system-scoped groups.
func getAllGroupsForUser(ctx context.Context, client *http.Client, baseURL, token, customerName, projectID string, expandParentProjectRoles bool, tokenInfo *tokenInfo, logger *slog.Logger) ([]string, error) {
	if projectID != "" {
		ok, err := projectExists(ctx, client, baseURL, token, projectID)
		if err != nil {
			return nil, err
		}
		if !ok {
			return nil, fmt.Errorf("keystone: project %q does not exist", projectID)
		}
	}

	var userGroups []string
	// SSO group IDs need their own role-assignment lookups: Keystone's
	// effective mode only expands stored group memberships.
	var ssoGroupIDs []string
	var localGroupIDs []string

	// The full group list is only needed to fill in a name or domain that
	// Keystone left out, so fetch it lazily, at most once.
	var allGroups []keystoneGroup
	allGroupsLoaded := false
	resolve := func(g keystoneGroup) (keystoneGroup, bool, error) {
		if len(g.Name) > 0 && len(g.DomainID) > 0 {
			return g, true, nil
		}
		if !allGroupsLoaded {
			var err error
			allGroups, err = getAllKeystoneGroups(ctx, client, baseURL, token)
			if err != nil {
				return g, false, err
			}
			allGroupsLoaded = true
		}
		found, ok := findGroupByID(allGroups, g.ID)
		if !ok || len(found.Name) == 0 || len(found.DomainID) == 0 {
			return g, false, nil
		}
		return found, true, nil
	}

	// 1. Get SSO groups
	// For SSO users, groups are passed down through the federation API.
	if tokenInfo.User.OSFederation != nil {
		for _, osGroup := range tokenInfo.User.OSFederation.Groups {
			// Federated tokens may carry only the group ID; fill in the
			// name and domain from Keystone.
			resolved, ok, err := resolve(osGroup)
			if err != nil {
				return nil, err
			}
			if !ok {
				logger.Warn("SSO group not found, skipping", "groupID", osGroup.ID, "userID", tokenInfo.User.ID)
				continue
			}
			userGroups = append(userGroups, keystoneGroupClaim(resolved))
			ssoGroupIDs = append(ssoGroupIDs, resolved.ID)
		}
	}

	// 2. Get local groups
	// For local users, fetch the groups stored in Keystone.
	localGroups, err := getUserLocalGroups(ctx, client, baseURL, tokenInfo.User.ID, token)
	if err != nil {
		return nil, err
	}

	for _, localGroup := range localGroups {
		resolved, ok, err := resolve(localGroup)
		if err != nil {
			return nil, err
		}
		if !ok {
			logger.Warn("local group not found, skipping", "groupID", localGroup.ID, "userID", tokenInfo.User.ID)
			continue
		}
		userGroups = append(userGroups, keystoneGroupClaim(resolved))
		localGroupIDs = append(localGroupIDs, resolved.ID)
	}

	// Effective user role assignments: direct, through local groups, and
	// inherited. Covers project and domain scopes, not system.
	roleAssignments := []roleAssignment{}
	localUserRoleAssignments, err := getRoleAssignments(ctx, client, baseURL, token, getRoleAssignmentsOptions{
		userID:                   tokenInfo.User.ID,
		projectID:                projectID,
		expandParentProjectRoles: expandParentProjectRoles,
	}, logger)
	if err != nil {
		logger.Error("failed to fetch role assignments for user", "userID", tokenInfo.User.ID, "error", err)
		return userGroups, err
	}
	roleAssignments = append(roleAssignments, localUserRoleAssignments...)

	// System roles, held directly or through any of the user's groups.
	// A 403 here only means this deployment's policy doesn't let the service
	// account list system assignments: warn and carry on without system-role
	// groups rather than refusing every sign-in. Other failures still fail.
	systemRoleAssignments, err := getSystemRoleAssignments(ctx, client, baseURL, token, tokenInfo.User.ID, append(slices.Clone(localGroupIDs), ssoGroupIDs...))
	switch {
	case errors.Is(err, errSystemRolesForbidden):
		logger.Warn("service account may not list system role assignments; system-role groups omitted (grant it permission to list role assignments with scope.system=all to include them)", "userID", tokenInfo.User.ID)
	case err != nil:
		logger.Error("failed to fetch system role assignments", "userID", tokenInfo.User.ID, "error", err)
		return userGroups, err
	}
	roleAssignments = append(roleAssignments, systemRoleAssignments...)

	// Role assignments of SSO groups.
	for _, groupID := range ssoGroupIDs {
		groupRoleAssignments, err := getRoleAssignments(ctx, client, baseURL, token, getRoleAssignmentsOptions{
			groupID:   groupID,
			projectID: projectID,
		}, logger)
		if err != nil {
			logger.Error("failed to fetch role assignments for group", "groupID", groupID, "error", err)
			return userGroups, err
		}
		roleAssignments = append(roleAssignments, groupRoleAssignments...)
	}

	if len(roleAssignments) == 0 {
		logger.Warn("no role assignments found")
		return pruneDuplicates(userGroups), nil
	}

	// 3. Now create groups based on the role assignments
	roleGroups := make([]string, 0, len(roleAssignments))

	// get the customer name to be prefixed in the group name
	// if customerName is not provided in the keystone config get it from keystone host url.
	if customerName == "" {
		customerName, err = getHostname(baseURL)
		if err != nil {
			return userGroups, err
		}
	}
	for _, ra := range roleAssignments {
		if ra.Role.Name == "" {
			// Ignore role assignments Keystone couldn't resolve a name for
			continue
		}
		switch {
		case ra.Scope.Project != nil:
			roleGroups = append(roleGroups, generateProjectIDGroupName(*ra.Scope.Project, ra.Role, customerName))
		case ra.Scope.Domain != nil:
			roleGroups = append(roleGroups, generateDomainGroupName(*ra.Scope.Domain, ra.Role, customerName))
		case ra.Scope.System != nil:
			roleGroups = append(roleGroups, generateSystemGroupName(ra.Role, customerName))
		}
	}

	// combine local groups + sso groups + role groups
	userGroups = append(userGroups, roleGroups...)
	return pruneDuplicates(userGroups), nil
}

func getTokenInfo(ctx context.Context, client *http.Client, baseURL, token string, logger *slog.Logger) (*tokenInfo, error) {
	// https://developer.openstack.org/api-ref/identity/v3/#password-authentication-with-unscoped-authorization
	authTokenURL, err := url.JoinPath(baseURL, "v3", "auth", "tokens")
	if err != nil {
		return nil, err
	}
	logger.Debug("fetching keystone token info", "url", authTokenURL)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, authTokenURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("X-Auth-Token", token)
	req.Header.Set("X-Subject-Token", token)
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusNotFound {
		// Expired, revoked or unknown token.
		logger.Info("keystone token not valid", "statusCode", resp.StatusCode)
		return nil, fmt.Errorf("%w: get token info: status %d", errInvalidCredentials, resp.StatusCode)
	}
	if resp.StatusCode >= 400 {
		logger.Error("failed to get token info", "statusCode", resp.StatusCode, "response", strings.ReplaceAll(string(data), "\n", ""))
		return nil, fmt.Errorf("keystone: get token info: error status code %d", resp.StatusCode)
	}

	tokenResp := &tokenResponse{}
	err = json.Unmarshal(data, tokenResp)
	if err != nil {
		return nil, err
	}

	return &tokenResp.Token, nil
}

// filterByProject keeps domain- and system-scoped assignments plus
// project-scoped assignments matching projectID, dropping every other
// project's assignments.
func filterByProject(ras []roleAssignment, projectID string) []roleAssignment {
	out := make([]roleAssignment, 0, len(ras))
	for _, ra := range ras {
		if ra.Scope.Project == nil || ra.Scope.Project.ID == projectID {
			out = append(out, ra)
		}
	}
	return out
}

func pruneDuplicates(ss []string) []string {
	set := make(map[string]struct{}, len(ss))
	ns := make([]string, 0, len(ss))
	for _, s := range ss {
		if _, ok := set[s]; ok {
			continue
		}
		set[s] = struct{}{}
		ns = append(ns, s)
	}
	return ns
}

// keystoneGroupPrefix namespaces raw Keystone group names (local and SSO) in
// the groups claim. Role groups always start with customerName, a DNS label
// that can't contain ':', so a Keystone group can't be named to impersonate
// a role group (e.g. "<customer>-<role>").
const keystoneGroupPrefix = "keystone:"

// keystoneGroupClaim returns the groups-claim name for a Keystone group:
// keystone:<domainID>/<groupName>. Group names are only unique per domain, and
// domain IDs never contain '/', so the result is unambiguous for any group
// name. The name is kept verbatim.
func keystoneGroupClaim(group keystoneGroup) string {
	return keystoneGroupPrefix + group.DomainID + "/" + group.Name
}

// normalizeRole maps Keystone's legacy "_member_" role to "member". Other role
// names are kept verbatim: the scope marker in the group name already keeps a
// role name from spoofing a group of another scope.
func normalizeRole(role namedIdentifier) string {
	if role.Name == "_member_" {
		return "member"
	}
	return role.Name
}

// generateProjectIDGroupName generates a group name for a project-scoped role
// assignment: <customerName>-p-<projectID>-<role>
func generateProjectIDGroupName(project projectScope, role namedIdentifier, customerName string) string {
	return customerName + "-p-" + project.ID + "-" + normalizeRole(role)
}

// generateDomainGroupName generates a group name for a domain-scoped role
// assignment: <customerName>-d-<domainID>-<role>
func generateDomainGroupName(domain namedIdentifier, role namedIdentifier, customerName string) string {
	return customerName + "-d-" + domain.ID + "-" + normalizeRole(role)
}

// generateSystemGroupName generates a group name for a system-scoped role
// assignment: <customerName>-s-<role>
func generateSystemGroupName(role namedIdentifier, customerName string) string {
	return customerName + "-s-" + normalizeRole(role)
}

func findGroupByID(groups []keystoneGroup, groupID string) (group keystoneGroup, ok bool) {
	for _, group := range groups {
		if group.ID == groupID {
			return group, true
		}
	}
	return group, false
}

// getHostname returns the hostname from the base URL
func getHostname(baseURL string) (string, error) {
	keystoneURL := baseURL
	parsedURL, err := url.Parse(keystoneURL)
	if err != nil {
		return "", err
	}
	customerFqdn := parsedURL.Hostname()
	// get customer name and not the full fqdn
	parts := strings.Split(customerFqdn, ".")
	hostName := parts[0]

	return hostName, nil
}
