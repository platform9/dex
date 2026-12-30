package keystone

// Config holds the configuration parameters for Keystone connector.
// Keystone should expose API v3
type Config struct {
	Domain             string `json:"domain"`
	Host               string `json:"keystoneHost"`
	AdminUsername      string `json:"keystoneUsername"`
	AdminPassword      string `json:"keystonePassword"`
	InsecureSkipVerify bool   `json:"insecureSkipVerify"`
	CustomerName       string `json:"customerName"`

	// RootCA is the path to a PEM file of CA certificates to trust when
	// talking to Keystone (e.g. a private CA in an air-gapped install).
	// Added to the system trust store, not a replacement for it.
	RootCA string `json:"rootCA,omitempty"`

	// RootCAData is PEM-encoded CA certificates, given inline instead of as
	// a file. Useful when the connector is created through the gRPC API by
	// a process that can't place files in Dex's pod. Can be combined with
	// RootCA; both are added to the system trust store.
	RootCAData string `json:"rootCAData,omitempty"`

	// UserDomainID is the Keystone domain end users sign in to when the
	// request names none. Defaults to "default". Distinct from Domain,
	// which is the admin service account's domain.
	UserDomainID string `json:"userDomainID,omitempty"`

	// AllowDomainInUsername lets users from other domains sign in from the
	// web form by typing "name@domain", where domain is a Keystone domain
	// name or ID. If the part after the last '@' is not a Keystone domain,
	// the whole string is used as the username in UserDomainID, so
	// email-style usernames keep working.
	AllowDomainInUsername bool `json:"allowDomainInUsername,omitempty"`

	// ServiceAccountScope is the scope of the service account's token.
	// Empty (default) asks for an unscoped token, as before. "system" asks
	// for a system-scoped token, which newer Keystone policies (PCD
	// v2026.8 and later) require to list domains, users and role
	// assignments. The account then needs a system role, e.g. reader.
	ServiceAccountScope string `json:"serviceAccountScope,omitempty"`

	// ShowDomainField adds a "Domain" field (name or ID) to the web login
	// page, so users outside the default domain can sign in from the
	// browser. Empty means UserDomainID. Off by default.
	ShowDomainField bool `json:"showDomainField,omitempty"`

	// HomeDomainGroup adds <customerName>-u-<domainID> to the groups, so an
	// app can tell which domain (customer) the user belongs to even when
	// the user has no role there. Off by default.
	HomeDomainGroup bool `json:"homeDomainGroup,omitempty"`

	// ExpandParentProjectRoles controls roles a user gets on a parent
	// project with "inherit to projects". Off (default): one group for the
	// parent project, as before. On: one group per sub-project, which is
	// what Keystone means but can add many groups. Roles inherited from a
	// domain always stay one domain group.
	ExpandParentProjectRoles bool `json:"expandParentProjectRoles,omitempty"`
}

// FederationConfig holds the configuration parameters for Keystone federation connector.
// This connector supports SSO authentication via Shibboleth and SAML.
type FederationConfig struct {
	// Domain is domain ID, typically "default"
	Domain string `json:"domain"`
	// Host is Keystone host URL, e.g. https://keystone.pf9.com:5000
	Host string `json:"keystoneHost"`
	// AdminUsername is Keystone admin username
	AdminUsername string `json:"keystoneUsername"`
	// AdminPassword is Keystone admin password
	AdminPassword string `json:"keystonePassword"`
	// CustomerName is customer name to be used in group names
	CustomerName string `json:"customerName"`
	// ShibbolethLoginPath is Shibboleth SSO login endpoint path, typically '/sso/{IdP}/Shibboleth.sso/Login'
	ShibbolethLoginPath string `json:"shibbolethLoginPath,omitempty"`
	// FederationAuthPath is OS-FEDERATION identity providers auth path, typically '/keystone/v3/OS-FEDERATION/identity_providers/{IdP}/protocols/saml2/auth'
	FederationAuthPath string `json:"federationAuthPath,omitempty"`
	// TimeoutSeconds is the timeout for HTTP requests in seconds
	TimeoutSeconds int `json:"timeoutSeconds,omitempty"`
	// ServiceAccountScope: see Config.ServiceAccountScope.
	ServiceAccountScope string `json:"serviceAccountScope,omitempty"`
	// ExpandParentProjectRoles: see Config.ExpandParentProjectRoles.
	ExpandParentProjectRoles bool `json:"expandParentProjectRoles,omitempty"`
}

// userKeystone represents a Keystone user
type userKeystone struct {
	Domain       domainKeystone `json:"domain"`
	ID           string         `json:"id"`
	Name         string         `json:"name"`
	OSFederation *struct {
		Groups           []keystoneGroup `json:"groups"`
		IdentityProvider struct {
			ID string `json:"id"`
		} `json:"identity_provider"`
		Protocol struct {
			ID string `json:"id"`
		} `json:"protocol"`
	} `json:"OS-FEDERATION"`
}

// domainKeystone represents a Keystone domain
type domainKeystone struct {
	ID   string `json:"id,omitempty"`
	Name string `json:"name,omitempty"`
}

// loginRequestData represents a login request with unscoped authorization
type loginRequestData struct {
	auth `json:"auth"`
}

// auth represents the authentication part of a login request
type auth struct {
	Identity identity `json:"identity"`
	// Scope is omitted for unscoped tokens.
	Scope *authScope `json:"scope,omitempty"`
}

// authScope asks Keystone for a scoped token. Only system scope is used.
type authScope struct {
	System *systemScope `json:"system,omitempty"`
}

// identity represents the identity part of an authentication request
type identity struct {
	Methods  []string `json:"methods"`
	Password password `json:"password"`
	// Totp carries the second-factor passcode. Omitted entirely for
	// non-MFA logins so the request body is unchanged from before.
	Totp *totp `json:"totp,omitempty"`
}

// password represents the password authentication method
type password struct {
	User user `json:"user"`
}

// user represents a user for authentication
type user struct {
	Name     string         `json:"name"`
	Domain   domainKeystone `json:"domain"`
	Password string         `json:"password"`
}

// totp represents the TOTP (MFA) authentication method
type totp struct {
	User totpUser `json:"user"`
}

// totpUser identifies the user for the totp authentication method
type totpUser struct {
	Name     string         `json:"name"`
	Domain   domainKeystone `json:"domain"`
	Passcode string         `json:"passcode"`
}

// tokenInfo represents information about a token
type tokenInfo struct {
	User  userKeystone `json:"user"`
	Roles []role       `json:"roles"`
}

// tokenResponse represents a response containing a token
type tokenResponse struct {
	Token tokenInfo `json:"token"`
}

// keystoneGroup represents a Keystone group
type keystoneGroup struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	DomainID string `json:"domain_id"`
}

// groupsResponse represents a response containing groups
type groupsResponse struct {
	Groups []keystoneGroup `json:"groups"`
}

// userResponse represents a response containing user information
type userResponse struct {
	User struct {
		Name     string `json:"name"`
		Email    string `json:"email"`
		ID       string `json:"id"`
		DomainID string `json:"domain_id"`
		// Enabled is nil when Keystone omits it (treated as enabled).
		Enabled *bool `json:"enabled,omitempty"`
	} `json:"user"`
}

// keystoneDomainResponse is the body of GET /v3/domains/{id}.
type keystoneDomainResponse struct {
	Domain keystoneDomain `json:"domain"`
}

// keystoneDomainsResponse is the body of GET /v3/domains.
type keystoneDomainsResponse struct {
	Domains []keystoneDomain `json:"domains"`
}

// keystoneDomain is a Keystone domain as returned by the domains API.
type keystoneDomain struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Enabled bool   `json:"enabled"`
}

// role represents a Keystone role
type role struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	DomainID    string `json:"domain_id"`
	Description string `json:"description"`
}

// identifierContainer represents an object with an ID
type identifierContainer struct {
	ID string `json:"id"`
}

// namedIdentifier represents an object with an ID and a Name, as returned
// by Keystone when a request includes include_names=true.
type namedIdentifier struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// projectScope represents a project scope for authorization, including its
// owning domain (only populated when the role_assignments request includes
// include_names=true).
type projectScope struct {
	ID     string          `json:"id"`
	Name   string          `json:"name"`
	Domain namedIdentifier `json:"domain"`
}

// systemScope represents a system-wide scope for authorization.
type systemScope struct {
	All bool `json:"all"`
}

// roleAssignment represents a role assignment. Scope is exactly one of
// Project, Domain, or System, mirroring Keystone's own mutually-exclusive
// scope model.
type roleAssignment struct {
	Scope struct {
		Project *projectScope    `json:"project,omitempty"`
		Domain  *namedIdentifier `json:"domain,omitempty"`
		System  *systemScope     `json:"system,omitempty"`
	} `json:"scope"`
	User  identifierContainer `json:"user"`
	Group identifierContainer `json:"group"`
	Role  namedIdentifier     `json:"role"`
	// Links.Assignment points at the stored assignment a row comes from. In
	// effective mode, a row inherited from a domain points at
	// .../OS-INHERIT/domains/<domainID>/.../inherited_to_projects.
	// Links.PriorRole is set only on rows that effective mode added for an
	// implied role (e.g. member, implied by admin).
	Links struct {
		Assignment string `json:"assignment"`
		PriorRole  string `json:"prior_role,omitempty"`
	} `json:"links"`
}

// connectorData is stored with the refresh token.
//
// Token is kept only for federated (SSO) users, whose groups exist only in
// their Keystone token. Password users are refreshed with the service
// account, so their Keystone token is never stored: a refresh then doesn't
// fail when that token expires, and no live Keystone credential sits in
// Dex storage. Sessions written before this change may still carry a token
// with Federated unset; see conn.Refresh.
type connectorData struct {
	Token     string `json:"token,omitempty"`
	Federated bool   `json:"federated,omitempty"`
}

// getRoleAssignmentsOptions represents options for getting role assignments
type getRoleAssignmentsOptions struct {
	userID    string
	groupID   string
	projectID string // narrows the lookup to scope.project.id
	// expandParentProjectRoles keeps roles inherited from a parent project
	// as one row per sub-project instead of folding them back.
	expandParentProjectRoles bool
}
