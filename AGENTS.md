# Objectiveweb Auth — application development instructions

These instructions describe the v0.2.0 implementation in this repository. Check the application's installed version and its existing conventions before making changes. For older applications, follow [the upgrade guide](docs/UPGRADING-0.2.0.md); do not assume v0.1 APIs, schema, or OAuth behavior still apply.

## Installation and application bootstrap

- PHP 8.2+ and `objectiveweb/db:^0.8.0` are runtime requirements. Applications using the included controllers and `RequireRole` must also require `objectiveweb/router:^3.0` explicitly; Router and Phinx are development dependencies of Auth, not automatically installed into consumers. Install only the OAuth provider packages actually used (e.g. `league/oauth2-google`, `league/oauth2-facebook`).
- `Objectiveweb\Auth` is an abstract provider contract. Use `Objectiveweb\Auth\DBAuth` for production, or a custom provider implementing the contract. `BasicAuth` is an in-memory reference/test implementation, not a persistent user store or HTTP Basic Authentication implementation.
- Configure PHP sessions before dispatch or output. Use HTTPS, Secure/HttpOnly session cookies, an appropriate SameSite policy (normally Lax for top-level OAuth callbacks), strict session mode, and a session backend shared by application replicas. Configure expiration and server-side revocation according to the application's policy. Do not log session IDs.
- Register one Auth service under its abstract type so controllers, middleware and application services resolve the same provider. Use the same DB connection/container as application repositories where shared transactions are required.

Example bootstrap fragment (the application supplies its existing Router, DB and delivery services):

```php
use Objectiveweb\Auth;
use Objectiveweb\Auth\DBAuth;
use Objectiveweb\DB;
use Objectiveweb\Auth\Controller\AuthController;

$app->addRule(Auth::class, [
    'instanceOf' => DBAuth::class,
    'shared' => true,
    'constructParams' => [
        $app->create(DB::class),
        [
            'token' => 'token',
            'disabled_at' => 'disabled_at',
            'register_scope' => Auth::ANONYMOUS,
        ],
    ],
]);

// Register all DI rules, request guards and serializers before dispatch.
$app->controller('/auth', AuthController::class);
```

Configure DB as a shared service before this fragment. Add delivery callbacks before enabling public recovery/invitations, and choose the registration policy explicitly. Inject `Auth $auth` into constructors; avoid separately creating a DBAuth instance or changing its public configuration per request. Test shared resolution in the actual application.

## Database and migrations

Apply all bundled migrations in `db/` (or equivalent application-owned migrations) before deploying. Phinx is a migration tool; the provider does not create or upgrade tables automatically. Use logical table names in DBAuth; configure physical prefixes consistently in DB and Phinx, never twice.

| Logical table | Purpose |
| --- | --- |
| `user` | Internal primary key, unique UUID, nullable bcrypt password hash, profile columns, reset-token digest and expiry, lifecycle state |
| `user_credentials` | Unique pair (provider, uid), owning user ID, profile, timestamps, credential-specific verification digest/expiry and verified_at |
| `role` | Unique global role names |
| `user_roles` | User-to-role memberships |
| `delegations` | Optional user-to-user ability relation, explicitly configured |

- Seed application role definitions (including an initial admin if using the management controller). Both role tables must be enabled together or both set to null. The roles array is hydrated from memberships, not a column on the user table.
- Default DBAuth fields include `id`, `uuid`, `created`, `password`, `roles`; user-table last_login is disabled by default, credential timestamps are enabled. Reset support and suspension checks are disabled until `token` and `disabled_at` are configured. Keep expiry fields enabled.
- Match foreign keys, uniqueness constraints and exact credential identity comparison in custom schemas. The MySQL migration uses utf8mb4_0900_bin for provider and uid (exact, NO PAD comparison); verify your target database supports the schema. Normalize application email/phone identifiers consistently without rewriting external OAuth subject IDs.
- For an upgrade, preserve existing account ownership, migrate roles and credentials explicitly, invalidate legacy plaintext reset tokens, and require fresh proof for unverified recovery channels. Never bulk-verify credentials merely because they were previously used for password login.
- Store only password hashes and token digests. Passwords passed to register()/passwd() are plaintext; never pre-hash them with Auth::hash(). Use application password policy and account throttling; bcrypt has a 72-byte password input limit.

## Sessions and authorization

`check()` only tests the presence of the session principal. It does not query the backend. `user()` returns the current session user by reference and throws UserException (403) if absent; treat it as read-only. Never write request fields directly into the principal.

- `authenticate($uid, $password)` verifies local credentials and returns the raw user plus selected provider without logging in. Treat that result as internal secret-bearing data.
- `login($uid, $password)` verifies credentials, establishes a sanitized principal and records credential login metadata. The configured login_providers are searched in order (default local, email); the first matching credential is used. Invalid passwords, unknown users and suspended accounts share an invalid-credentials response in ordinary cases.
- `establish_session($user)` is a trusted internal boundary, not a public login endpoint. It checks active status, regenerates the active PHP session ID, stores sanitized data and invalidates the previous management CSRF token. Use only after proof of identity.
- `reload()` refreshes the principal from the provider. `revalidate()` reloads and returns false (logging out) on deleted, suspended or otherwise unreloadable users. Use revalidation before protected operations; a failed DB/context callback can also invalidate the session.
- `logout()` clears the configured Auth principal and management CSRF keys; it does not destroy the whole PHP session, revoke all devices or clear every application/OAuth session field. Implement full session cleanup and invalidation when required. Password changes do not automatically revoke other authenticated sessions.

### Router middleware

```php
use Objectiveweb\Auth;
use Objectiveweb\Auth\Middleware\RequireRole;
use Objectiveweb\Router\Middleware;

#[Middleware(RequireRole::class, Auth::AUTHENTICATED)]
class AccountController
{
    public function __construct(private Auth $auth) {}

    public function index(array $query): array
    {
        return ['name' => $this->auth->user()['name'] ?? null];
    }
}
```

`RequireRole` revalidates existing sessions, checks the intersection of required grants with current grants and returns the controller argument array. Use Auth::ANONYMOUS (anon), Auth::AUTHENTICATED (auth), Auth::ALL (either) or named global roles. An array means **any of these grants**, not all. An unauthenticated rejection is 401; a logged-in user lacking a grant receives 403. Reserve anon/auth for framework markers; do not assign them as ordinary database roles.

Router v3 method-level attributes replace class/default middleware of the same class; do not weaken a guard accidentally. The legacy controller before()/beforePost() hooks are not the v3 authorization mechanism. Raw route callbacks and direct controller/provider calls do not automatically execute attributes. If wrapping endpoints explicitly, run the equivalent role guard and enforce the correct HTTP method and CSRF policy.

**Response privacy:** RequireRole::after() adds the current session user as `_user` to array responses when that field is not already set. This can be useful for server-rendered views but also affects JSON APIs. It does not add it to a Collection response. Use explicit DTOs or application response middleware to limit/remove this field; do not put confidential information in the session context. Never assume all fields returned by Auth are suitable for a public response.

### Global roles, resource abilities and application context

Use the following distinct APIs for permission checks (all revalidate before checking):

```php
$auth->user_can('admin');              // exact global role membership
$auth->user_can('delegate', 42);        // user relation for integer target ID
$auth->user_can('manage', 'item', 10);  // ability on one integer resource ID
$ids = $auth->user_can('manage', 'item'); // sorted unique accessible IDs
```

The overloads distinguish an integer from a string; validate and cast URL identifiers before calling. Invalid signatures and unknown DBAuth relation types can throw. Missing authentication gives false (or [] for a resource list). Relation checks do not automatically grant all resources to a global admin; define explicit application policy for any override.

Configure DBAuth relations for read-side permission checks using table, subject_key, target_key and either ability_key or role_key plus role_abilities. Optional eager=true or an eager select-options array hydrates relation rows on get()/query(); these rows are scoped to the subject, not necessarily filtered by the requested ability. Do not use arbitrary client-supplied relation names or DB filter/sort expressions.

Use `user_context_callback` for derived application data needed in the session:

```php
'user_context_callback' => static function (array $user) use ($app): array {
    return [
        'venues' => $app->create(App\Service\UserService::class)
            ->getVenueIds($user['id']),
    ];
},
```

This callback receives a sanitized user without a prior context field and must return an array. It runs whenever the session user is set (including login/OAuth and reload/revalidation); context is not automatically included in ordinary get()/query() records. Keep it small, read-only, efficient and safe to expose to the signed-in user. Do not recursively call user_can()/revalidate() from the callback. Refresh context after changing the current user's assignments and revalidate on future protected requests for other users.

**Application ownership:** managed_relations, get_managed_relations() and sync_managed_relations() are removed. Implement association CRUD, ID validation, tenant/ownership checks, and transactional assignment updates in the application's own services and controllers. For example, validateVenueIds(), getVenueIds() and syncVenueIds() belong to the application, not Auth. The generic UserController rejects managed_relations. Merely configuring a relation for access checks does not transfer deletion ownership to Auth. Only set auth_owned=true for genuinely Auth-owned relation rows; target_is_user=true additionally allows cleanup of rows pointing to a deleted user. Protect application history with foreign keys, application transactions and deletion_guard_callback.

## Authentication endpoints

Example conventional mount: `$app->controller('/auth', AuthController::class)`. For OAuth, register the more specific /auth/oauth mount first. Router v3 is an immediate dispatcher: a broad controller can intercept later paths.

| Method and path | Action / request |
| --- | --- |
| GET /auth | index(): current principal, credentials and _csrf; anonymous returns null (routing continues) |
| POST /auth | post(): uid and configured password field |
| POST /auth/register | postRegister(): uid (email), password, optional name/image |
| GET /auth/logout | getLogout(): clears Auth session, optional validated same-origin redirect |
| POST /auth/password | postPassword(): anonymous recovery by uid, or authenticated password change |
| POST /auth/token | postToken(): token, password, confirm |
| POST /auth/verifyCredential | postVerifyCredential(): provider, uid, token |

The table shows intended routes, not a verb allowlist. Router's unprefixed public-method fallback can expose actions under unintended paths or methods. AuthController has legacy GET logout (including HEAD via Router); prefer an application-owned CSRF-protected POST logout if possible. A logout redirect must be a same-origin path starting with a single slash, with no backslashes/control characters. Never reintroduce unrestricted redirects.

Use a strict route allowlist or request-level guard for auth endpoints, validate body type before dispatch, and reject unexpected methods/segments. In particular, a direct callback route needs explicit equivalent role checks. Require HTTPS; add Cache-Control: no-store for auth/session/pending-account/admin responses. Apply CSRF/login-CSRF protections, origin checks and rate limits where appropriate. Do not equate CORS with authorization. Test actual HTTP behavior rather than relying only on direct PHP calls.

### Registration and local credentials

- register_scope controls the public controller (default anonymous; use authenticated grants or specific roles for restricted registration). Authenticated registration requires POST with JSON, URL-encoded or multipart form data, and a valid X-CSRF-Token header or _csrf body field. Public anonymous registration does not enforce this token.
- Public registration creates only a local credential, strips roles regardless of register_allow_grants, and accepts only name/image as extra profile fields. Do not trust this legacy configuration option to enable grants. Set an explicit policy for password strength and contact verification. A missing/empty password triggers the invitation path, not an ordinary passwordless public sign-in.
- Direct register()/update()/passwd()/delete() are trusted service APIs, not substitutes for controller permissions. They accept broader data; whitelist fields and enforce caller permissions, including tenant scope. Do not let a public request supply provider, roles, verified_at, user IDs or arbitrary profile columns.
- A credential identifies a user by exact (provider, uid). Local password login is independent of verified_at. Do not confuse having a usable password with ownership of the email/phone contact.
- get() and get_credential() can return secret-bearing raw records (hashes, token digests, profile data). sanitize_user() removes configured password and user reset fields, not arbitrary application secrets. get_credentials() returns normalized metadata (uid, provider, profile, verified_at, last_login, created) without the credential token. Minimize profile fields in public responses.

## Password recovery, invitations and credential verification

There are **two independent token systems**. A user reset token changes the local password; a credential verification token proves ownership of one provider/UID. Neither token is a general authentication bearer token.

### Password reset and change

- Enable `token => 'token'` and keep `token_expires_field => 'token_expires_at'` (default TTL 3600 seconds). DBAuth hashes reset tokens with SHA-256, atomically consumes valid tokens, checks expiry and invalidates outstanding resets when a password changes. The plaintext returned by update_token() must be delivered out of band, never sent as an API response or logged.
- Anonymous POST /auth/password searches recovery_providers (default local/email/phone) for the first independently verified credential. Unverified addresses are ineligible. The normal response is [] regardless of credential existence, including callback delivery failure; do not add enumeration signals. Configure token support and delivery before exposing the route. Suspended-account recovery policy and cross-session password-change revocation remain application concerns.
- POST /auth/token redeems the user token with password/confirm; it returns a sanitized user, not an authenticated session.
- Authenticated POST /auth/password requires exact application/json, X-CSRF-Token, current_password, password and confirm. Obtain _csrf from GET /auth after login; refresh after authentication transitions. Passwordless accounts cannot set a password merely by holding a session; use a verified recovery or reauthentication flow. Disabling management_csrf does not disable this separate password-change check.

### Credential verification

1. In trusted application code, verify the caller's authority over the account and validate the target contact channel.
2. Call `$auth->issue_credential_token($userId, $provider, $uid)` for an unverified credential owned by that user. The provider must be in credential_token_providers (local/email/phone by default). Deliver the secret only to the independent contact channel; no issuance endpoint is supplied by Auth.
3. Redeem via POST /auth/verify-credential or verify_credential_token(provider, uid, token). Successful redemption is scoped, expiring and one-time, marks that credential verified, and does not create a logged-in session.

Renaming a credential to a different provider or UID clears verification and outstanding proof tokens. Creating a credential does not verify it. The provider prevents deletion of the last credential, but this is a row-count invariant, not a guarantee the remaining credential can actually authenticate. Enforce recovery/last-usable-login policy before changing identities. Never expose mark_credential_verified(), register_verified_credential() or link_verified_credential() as public write methods; they require independently validated provider proof.

### Delivery and audit callbacks

| Configuration | Callback contract |
| --- | --- |
| register_callback | (user): ordinary public password registration, after creation |
| token_callback | (credential): anonymous recovery, plaintext secret in credential['token'] |
| invitation_callback | (sanitizedUser, credentials, plaintextToken): new/existing account invitation |
| reset_callback | (sanitizedUser, credentials, plaintextToken): admin-initiated reset |
| audit_callback | (actorId, targetUserId, action, metadata): selected management/OAuth events |
| deletion_guard_callback | (userId): false or conflict message prevents deletion |

Set dedicated invitation/reset callbacks; their legacy fallbacks use different signatures from ordinary registration/recovery. Invitations require token configuration and delivery callback before user creation. DBAuth runs invitation delivery within the registration transaction and rolls back on failure; external email/SMS side effects cannot be rolled back. Prefer a transactional outbox where reliable delivery is necessary. For existing-account resets, token rotation precedes callback delivery. Do not log secrets, expose recipient/profile data unnecessarily or assume audit callbacks cover every direct provider call.

## OAuth integration

Install the desired League provider library explicitly. Configure each provider's clientId, clientSecret and **fixed registered redirectUri** from trusted configuration, never from request headers. OAuthController accepts the provider configuration and an optional same-origin pending-account page path (default /?oauth=choose-account).

```php
use Objectiveweb\Auth\Controller\OAuthController;

$app->controller('/auth/oauth', OAuthController::class, [
    'google' => [
        'clientId' => getenv('GOOGLE_CLIENT_ID'),
        'clientSecret' => getenv('GOOGLE_CLIENT_SECRET'),
        'redirectUri' => 'https://app.example/auth/oauth/google',
    ],
], '/account/choose');
// Register /auth/oauth before /auth.
```

The callback URL must be absolute HTTPS (HTTP only for explicitly configured loopback development URLs); no embedded credentials or fragments. Preserve the same PHP session across redirect and callback. Provider-specific state and PKCE S256 verifier are session-bound, one-time, principal-bound and expire after 600 seconds. Use compatible provider versions; no callback query parameter may change the recorded login/link intent.

Three separate flows:

- **Known verified external identity:** GET /auth/oauth/google starts login or receives callback. A matching verified provider subject signs in its owner. An unverified external credential is rejected; do not silently verify it. Profile email is a display hint, never identity proof or permission to merge accounts.
- **Unknown identity, anonymous:** callback stores a ten-minute pending identity in the session and redirects to the application account-choice page. It does not create a local user or log in. The user explicitly chooses to create an OAuth-only account (respecting register_scope), or proves an existing account with its password, or cancels.
- **Explicit linking, already signed in:** POST /auth/oauth/link/google with JSON and X-CSRF-Token returns authorization_url. Navigate the browser to that URL; the callback verifies the original principal and explicit intent. A normal OAuth login never implicitly attaches a new identity to the current user.

For the account-choice page, conventional Router v3 paths under the OAuthController mount are:

| Request | Controller method |
| --- | --- |
| GET /auth/oauth/pendingAccount | getPendingAccount() |
| POST /auth/oauth/createAccount | postCreateAccount() (optional name only) |
| POST /auth/oauth/existingAccount | postExistingAccount() (uid, password) |
| POST /auth/oauth/cancelPendingAccount | postCancelPendingAccount() |

**Routing caution:** Router v3 converts hyphens to underscores, not camelCase. The table uses matching camelCase action segments for conventional dispatch; explicitly map any desired kebab-case or nested aliases. The example frontend in examples/oauth-account-choice.html and README use nested /pending, /pending/create, /pending/existing and /pending/cancel paths; these require application-defined mappings, with the equivalent RequireRole checks. Do not assume the nested paths are automatically handled by controller(). OAuthController inherits AuthController public actions, so restrict exposed routes to those actually required.

Pending actions require JSON POST and the pending DTO's _csrf header in the same session; wrong existing-account passwords allow retry until expiry, but successful/consumed proof cannot be replayed. Do not serialize raw pending profile, provider subject or access tokens to the browser. On success obtain fresh CSRF and update the UI only after checking HTTP status. Custom providers must implement atomic verified registration/link hooks; DBAuth persists verification and identity in the same transaction. Do not replace this with separate register-then-verify writes.

## Admin user-management API

Mount `Objectiveweb\Auth\Controller\UserController` under an application-owned prefix (e.g. /api/users) only if needed. It requires the admin global role, not a tenant-specific membership; use separate application endpoints for scoped administration. Ensure requests cannot bypass its middleware.

| Method/path relative to /api/users | Behavior |
| --- | --- |
| GET / | Collection list; q, role, status, page, size, sort |
| GET /roles | Known role names and _csrf |
| GET /{id} | Sanitized detail, credentials, lifecycle status and _csrf |
| GET /{id}/credentials | Credential metadata |
| POST / | Create or invite user |
| PUT /{id} | Update profile/global roles/lifecycle fields |
| POST /{id}/credentials | Create provider/uid/profile mapping |
| PUT /{id}/credentials | Rename using provider, uid, new_provider (optional), new_uid |
| DELETE /{id}/credentials/{provider}/{uid} | Delete one credential (URL-encode segments) |
| POST /{id}/suspend or /activate | Suspend/activate |
| POST /{id}/invite or /password-reset | Deliver setup/reset token |
| DELETE /{id} | Guarded deletion |

With default management_csrf, HTTP writes require JSON and X-CSRF-Token from detail/roles/current principal. The guard is not a general method allowlist; preserve exact verbs. Collection pagination is zero-based (default size 20, capped at 100 by controller); sort fields/directions are whitelisted and status is active/suspended. role=unassigned finds users without roles. Use Collection::total()/contentRange() for pagination; decide how the application exposes this metadata rather than assuming a JSON envelope.

The table describes intended actions. Verify router argument binding for every endpoint: in particular, Router appends the query array immediately after path captures, but UserController::delete() has optional subresource arguments before its final query argument. A conventional DELETE /{id} can bind the query array as the resource and be rejected; use a carefully guarded application adapter supplying the intended null arguments until the library contract is aligned. Do not work around this by removing the controller's unknown-subresource guard.

Roles accepted by the HTTP management API must already exist; trusted DBAuth writes can create missing definitions. Providing roles replaces memberships; omitting roles preserves them. The controller prevents self-deletion, self-suspension and removal of one's own admin role; DBAuth also transactionally protects the final active admin against removal/suspension/deletion. Preserve these safeguards and do not bypass them with direct SQL. Prefer suspension when application history exists. Configure disabled_at to enable lifecycle checks. Direct service writes do not automatically enforce every controller self-action restriction.

## Error responses and operational security

AuthException and UserException extend Exception; use their numeric HTTP status codes where valid. Router v3 converts non-HTTP exception codes to 500, negotiates HTML/JSON and redacts default 5xx messages in production. Not every validation exception currently has a 4xx code. Do not expose raw exception objects or depend on their exact message wording.

If the application needs a stable JSON envelope, register an exact-class serializer for AuthException and UserException separately before dispatch (Router serializers are static and custom exception serializers bypass default redaction):

```php
use Objectiveweb\Router;
use Objectiveweb\Auth\AuthException;
use Objectiveweb\Auth\UserException;

$serialize = static function (\Throwable $error): array {
    return ['message' => match ($error->getCode()) {
        400, 401, 403, 404, 409, 410, 415, 422 => 'Request could not be completed',
        default => 'Internal Server Error',
    }];
};
Router::addSerializer(AuthException::class, $serialize);
Router::addSerializer(UserException::class, $serialize);
```

This is an example generic envelope, not a required error format; preserve the application's status handling and acceptable representation. UserException::getUser() can contain other account data (e.g. duplicate-credential registration), so never serialize it automatically. Keep detailed diagnostics server-side without logging credentials, passwords, tokens, OAuth codes or session data.

Auth does not supply built-in rate limiting, MFA, password-strength enforcement, full session-device management or application tenant authorization. Implement these as needed. Rate-limit login, public registration, recovery, token redemption, credential proof issuance, OAuth initiation/choice and administrative actions; enforce request-size limits. Keep session and OAuth secrets out of source control; protect auth routes from caching and untrusted proxy headers. Use stable audit events and separately monitor failed authentication and delivery without account enumeration.

## Testing and release checklist

Run `vendor/bin/phpunit test` in the library. CI covers PHP 8.2–8.5, SQLite/provider unit tests, MySQL 8.0/8.4 migrations/auth flows, PostgreSQL 16 migration and role lookup, real League Google/Facebook classes with mocked HTTP transports, and separate production no-dev installation verification. This is not a substitute for testing the application's actual routes, session storage, schema, mail delivery and OAuth configuration.

Before releasing an application integration, verify:

- Shared DI provider, all migrations and initial admin provisioning, session fixation protection, logout/expiry behavior, deleted/suspended principal rejection and role changes across sessions.
- Intended endpoint methods, HEAD/GET behavior, middleware precedence, body shape validation, malformed requests, no direct-callback authorization bypass, CSRF, origin policy, rate limits and no-store headers.
- Registration scope, privilege injection rejection, verified/unverified recovery addresses, one-time/expired/rotated tokens, credential rename/delete, delivery failure and session refresh after password changes.
- OAuth state/PKCE, callback URI, same-session account choice, consent, conflict/replay/expiry behavior, verified identity ownership and rollback on failed linking.
- Admin permissions, self-action and final-active-admin safeguards, pagination, application-owned relationship changes and deletion restrictions, tenant isolation, and secret-free JSON/HTML responses.

References: [README](README.md), [upgrade guide](docs/UPGRADING-0.2.0.md), [release notes](docs/RELEASE-0.2.0.md), [provider contract](src/Auth.php), [DBAuth](src/Auth/DBAuth.php), [controllers](src/Auth/Controller/), [RequireRole](src/Auth/Middleware/RequireRole.php), [migrations](db/), [tests](test/) and [OAuth UI example](examples/oauth-account-choice.html). Follow the installed versions of Objectiveweb Router, Dice and DB as well.
