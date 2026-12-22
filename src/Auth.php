<?php

namespace Objectiveweb;

use Objectiveweb\DB\Collection;

abstract class Auth
{

    // Base access markers
    const ANONYMOUS = ['anon'];
    const AUTHENTICATED = ['auth'];
    const ALL = ['anon', 'auth'];

    public array $params;

    // Fixed valid bcrypt hash for uniform verification of unknown accounts.
    private const DUMMY_PASSWORD_HASH = '$2y$10$p7uZwkJNF9lGxXQ8ubwbEe.Ud1mjaN7gTrU59hKvMolizfH0cO0qa';

    function __construct(array $params)
    {
        $defaults = [
            'session_key' => 'ow_auth',
            'id' => 'id',
            'password' => 'password',
            'roles' => 'roles',
            'login_providers' => ['local', 'email'],
            'token' => NULL, // Name of the field that should store user tokens
            'token_expires_field' => 'token_expires_at',
            'token_ttl' => 3600,
            'credential_token_ttl' => 3600,
            'credential_token_providers' => ['local', 'email', 'phone'],
            'register_scope' => Auth::ANONYMOUS, // who is allowed to use /register
            'register_allow_grants' => false,
            'recovery_providers' => ['local', 'email', 'phone'],
            'register_callback' => null,
            'token_callback' => null,
            'invitation_callback' => null,
            'reset_callback' => null,
            'audit_callback' => null,
            'deletion_guard_callback' => null,
            'disabled_at' => null,
            'user_context_callback' => null,
            'management_csrf' => true,
            'management_csrf_session_key' => 'ow_auth_management_csrf',
        ];

        $this->params = array_merge($defaults, $params);
    }

    public static function hash($password = null)
    {
        if ($password === null) {
            // return a random token
            return bin2hex(random_bytes(16));
        }

        return \password_hash($password, PASSWORD_BCRYPT);
    }

    /**
     * Returns true if the user is logged on
     */
    public function check()
    {
        return !empty($_SESSION[$this->params['session_key']]);
    }

    public function is_active(array $user): bool
    {
        $field = $this->params['disabled_at'];
        return !is_string($field) || $field === '' || empty($user[$field]);
    }

    public function sanitize_user(array $user): array
    {
        foreach (['password', 'token', 'token_expires_field'] as $param) {
            $field = $this->params[$param] ?? null;
            if (is_string($field) && $field !== '') {
                unset($user[$field]);
            }
        }

        return $user;
    }

    public function establish_session(array $user): array
    {
        if (!$this->is_active($user)) {
            throw new Auth\AuthException('Account suspended', 403);
        }

        $this->regenerateSessionId();
        $this->user($this->sanitize_user($user));

        // The session may have been used anonymously (e.g. for an OAuth
        // account choice) or by a different principal. Do not carry a
        // previously issued CSRF token across this authentication boundary.
        unset($_SESSION[(string) $this->params['management_csrf_session_key']]);

        return $this->user();
    }

    protected function regenerateSessionId(): void
    {
        if (session_status() === PHP_SESSION_ACTIVE) {
            session_regenerate_id(true);
        }
    }

    /**
     * Reload the session principal so role and lifecycle changes take effect on
     * the very next protected request.
     */
    public function revalidate(): bool
    {
        if (!$this->check()) {
            return false;
        }

        try {
            $user = $this->reload();
        } catch (\Throwable) {
            $this->logout();
            return false;
        }

        if (!$this->is_active($user)) {
            $this->logout();
            return false;
        }

        return true;
    }

    /**
     * Verify an authenticated user's existing password using this provider's
     * raw user record. Providers with a different password backend may override
     * this method.
     *
     * Passwordless / OAuth-only accounts must use a verified reset or
     * reauthentication flow; an active session alone cannot set a password.
     */
    public function verify_password(mixed $userId, string $password): bool
    {
        $user = $this->get($userId);
        $field = (string) $this->params['password'];
        $hash = $user[$field] ?? null;

        if (!is_string($hash) || $hash === '' || password_get_info($hash)['algoName'] === 'unknown') {
            throw new Auth\AuthException('Password reset or reauthentication required', 403);
        }

        return password_verify($password, $hash);
    }

    public function management_csrf_token(): string
    {
        $key = (string) $this->params['management_csrf_session_key'];
        if (empty($_SESSION[$key]) || !is_string($_SESSION[$key])) {
            $_SESSION[$key] = bin2hex(random_bytes(32));
        }

        return $_SESSION[$key];
    }

    public function audit(string $action, int|string|null $targetUserId, array $metadata = []): void
    {
        $callback = $this->params['audit_callback'];
        if (!is_callable($callback)) {
            return;
        }

        $actorId = null;
        if ($this->check()) {
            $actorId = $this->user()[$this->params['id']] ?? null;
        }
        call_user_func($callback, $actorId, $targetUserId, $action, $metadata);
    }

    /**
     * Ensure the setup/reset token can actually be delivered before creating
     * an invited account or rotating an existing user's reset token.
     */
    protected function requireInvitationCallback(bool $reset = false): callable
    {
        $tokenField = $this->params['token'];
        if (!is_string($tokenField) || $tokenField === '') {
            throw new Auth\UserException('Token support is disabled', 400);
        }
        $callback = $this->params[$reset ? 'reset_callback' : 'invitation_callback']
            ?? ($reset ? $this->params['token_callback'] : $this->params['register_callback']);
        if (!is_callable($callback)) {
            throw new Auth\UserException('Invitation delivery is not configured', 400);
        }
        return $callback;
    }

    public function invite(int|string $userId, bool $reset = false): void
    {
        $callback = $this->requireInvitationCallback($reset);
        $user = $this->sanitize_user($this->get($userId));
        $credentials = [];
        if ($reset) {
            $token = $this->update_token($userId);
            $credentials = $this->get_credentials($userId);
        } else {
            $token = $this->issueInvitationToken($userId, $credentials);
        }
        call_user_func($callback, $user, $credentials, $token);
    }

    protected const INVITATION_TOKEN_PREFIX = 'inv.';

    protected function issueInvitationToken(int|string $userId, array &$credentials): string
    {
        $token = $this->update_token($userId);
        $credentials = $this->get_credentials($userId);

        return $token;
    }

    protected function invitationRecipient(array $credentials): ?array
    {
        foreach ($credentials as $credential) {
            if (in_array($credential['provider'], ['local', 'email'], true)
                && filter_var($credential['uid'], FILTER_VALIDATE_EMAIL)) {
                return $credential;
            }
        }

        return null;
    }

    protected function createInvitationToken(array $recipient): string
    {
        $prefix = self::INVITATION_TOKEN_PREFIX . self::hash() . '.';

        return $prefix . $this->invitationFingerprint($prefix, $recipient);
    }

    protected function invitationRecipientForToken(string $token, array $credentials): ?array
    {
        $separator = strrpos($token, '.');
        $prefix = substr($token, 0, $separator + 1);
        $fingerprint = substr($token, $separator + 1);
        foreach ($credentials as $credential) {
            if (hash_equals($this->invitationFingerprint($prefix, $credential), $fingerprint)) {
                return $credential;
            }
        }

        return null;
    }

    private function invitationFingerprint(string $prefix, array $credential): string
    {
        return substr(hash('sha256', $prefix . $credential['provider'] . "\0" . $credential['uid']), 0, 32);
    }

    public function user_can(string $ability, mixed ...$args): bool|array
    {
        if (count($args) === 0) {
            // Permission decisions must not trust roles or account status cached
            // at login. Revalidation also logs out deleted or suspended users.
            if (!$this->revalidate()) {
                return false;
            }

            $user = $this->user();
            $roleField = $this->params['roles'];
            $roles = is_array($user[$roleField] ?? null) ? $user[$roleField] : [];

            return in_array($ability, $roles, true);
        }

        $mode = null;
        if (count($args) === 1 && is_int($args[0])) {
            $mode = 'user_relation';
        } elseif (count($args) === 1 && is_string($args[0])) {
            $mode = 'resource_list';
        } elseif (count($args) === 2 && is_string($args[0]) && is_int($args[1])) {
            $mode = 'resource_relation';
        }

        if ($mode === null) {
            throw new \InvalidArgumentException('Invalid user_can() signature');
        }

        // Revalidate relation checks too: a stale session must not retain
        // access to associations after the account is disabled or removed.
        if (!$this->revalidate()) {
            return $mode === 'resource_list' ? [] : false;
        }

        $subjectId = $this->currentUserId();
        if ($subjectId === null) {
            if ($mode === 'resource_list') {
                return [];
            }

            return false;
        }

        if ($mode === 'user_relation') {
            return $this->userCanRelation($subjectId, 'user', $args[0], $ability);
        }

        if ($mode === 'resource_list') {
            return $this->userCanRelationList($subjectId, $args[0], $ability);
        }

        return $this->userCanRelation($subjectId, $args[0], $args[1], $ability);
    }

    private function currentUserId(): ?int
    {
        $idField = $this->params['id'];
        $user = $this->user();
        $id = $user[$idField] ?? null;
        if (is_int($id)) {
            return $id;
        }

        if (is_string($id) && ctype_digit($id)) {
            return (int) $id;
        }

        return null;
    }

    protected function userCanRelation(int $subjectId, string $resourceType, int $resourceId, string $ability): bool
    {
        return false;
    }

    protected function userCanRelationList(int $subjectId, string $resourceType, string $ability): array
    {
        return [];
    }

    /**
     * Validate local login credentials without changing the authenticated session
     * or recording a login. OAuth account linking uses this before committing
     * the external identity to the account.
     *
     * @return array{user: array, provider: string}
     */
    public function authenticate($uid, $password): array
    {
        $credential = false;
        $provider = null;
        foreach ($this->params['login_providers'] as $candidateProvider) {
            $candidateCredential = $this->get_credential($candidateProvider, $uid);
            if (!$candidateCredential) {
                continue;
            }
            $credential = $candidateCredential;
            $provider = $candidateProvider;
            break;
        }

        // Verify against a dummy hash for unknown or passwordless accounts.
        // Invalid usernames, passwords and suspended users share one error.
        $user = $credential ? $this->get($credential['user_id']) : null;
        $stored = is_array($user) ? ($user[$this->params['password']] ?? null) : null;
        $hash = is_string($stored) && $stored !== ''
            ? $stored : self::DUMMY_PASSWORD_HASH;
        $valid = \password_verify(is_string($password) ? $password : '', $hash);
        if (!$credential || !$valid || !$this->is_active($user)) {
            throw new Auth\AuthException('Invalid credentials', 401);
        }

        return ['user' => $user, 'provider' => (string) $provider];
    }

    public function &login($uid, $password)
    {
        $authenticated = $this->authenticate($uid, $password);
        $user = $this->establish_session($authenticated['user']);
        $this->update_credential(
            $user[$this->params['id']], $authenticated['provider'], $uid, null
        );
        return $user;
    }

    /**
     * Logs out the current user (unsets the session key)
     */
    public function logout()
    {
        unset(
            $_SESSION[$this->params['session_key']],
            $_SESSION[(string) $this->params['management_csrf_session_key']]
        );
    }

    /**
     * Reloads current user from the backend
     */
    public function reload()
    {
        $user = $this->user();
        $user = $this->get($user[$this->params['id']], $this->params['id']);

        return $this->user($user);
    }

    /**
     * Returns the current logged in user or sets the current login data
     * @param $user array
     * @return array user data, sets a new user on session if
     * @throws UserException if noone is logged in
     */
    public function &user($user = null)
    {
        if ($user) {
            $user = $this->sanitize_user($user);
            $callback = $this->params['user_context_callback'];
            if (is_callable($callback)) {
                // Context is derived by the application, never trusted from
                // user-supplied fields or an earlier session snapshot.
                unset($user['context']);
                $context = call_user_func($callback, $user);
                if (!is_array($context)) {
                    throw new \UnexpectedValueException('user_context_callback must return an array');
                }
                $user['context'] = $context;
            }
            $_SESSION[$this->params['session_key']] = $user;
        } else {
            if (!$this->check()) {
                throw new Auth\UserException('Not logged in', 403);
            }
        }


        return $_SESSION[$this->params['session_key']];
    }

    public function validate($user)
    {
        $uid = trim((string) ($user['uid'] ?? ''));

        if (empty($uid)) {
            throw new \Exception("Missing uid", 400);
        }

        $user['uid'] = $uid;

        if (isset($user[$this->params['password']])) {
            if (empty($user[$this->params['password']])) {
                throw new \Exception("Missing password", 400);
            }
        }

        return $user;
    }


    //

    abstract public function query($params = array(), $operator = "OR"): Collection;

    /**
     * Retrieves a user from the database
     * @param $user_id String user_id
     * @param $key String which key to lookup (id, token)
     * @return array user data
     * @throws UserException
     * @throws \Exception
     */
    abstract public function get($user_id, $key = 'id');

    /**
     * @param string $uid
     * @param string $password
     * @param array $data associative array of additional columns to store
     */
    abstract public function register($uid, $password = null, $data = array(), bool $invite = false);

    /**
     * Trusted integration hook for identities already proven by an OAuth
     * provider. Implementations must create the user AND verified credential
     * atomically; never allow a public caller to assert verification.
     *
     * Providers that cannot guarantee atomicity must fail closed.
     */
    public function register_verified_credential(array $data): array
    {
        throw new \LogicException('Atomic verified-credential registration is not supported by this provider');
    }

    /**
     *
     * Update a user's password
     *
     * @param $user_id
     * @param $password
     * @param $key String
     * @return bool TRUE on success
     * @throws UserException if no rows were updated
     */
    abstract public function passwd($user_id, $password, $key = 'id');

    /**
     *
     * Reset a user's password
     *
     * @param $token String
     * @param $password String new password
     * @return $user array user data on success
     * @throws UserException if no rows were updated
     */
    abstract public function passwd_reset($token, $password);

    /**
     * Update arbitrary user data
     * @param $user_id
     * @param array $data associative array of data
     * @param key String
     * @throws UserException if no rows were updated
     */
    abstract public function update($user_id, array $data, $key = 'id');

    abstract public function delete($user_id);

    /**
     * Generates a new token for the user and update the database
     * @param $user_id
     * @return string new token
     */
    abstract public function update_token($user_id);

    /**
     * Retrieves an account from credentials_table
     * @param $provider String provider
     * @param $userid String user_id
     * @return mixed account data or null if account not found
     * @throws \Exception
     */
    abstract public function get_credential($provider, $accountid);

    /**
     * List all credentials for a user.
     *
     * Returned rows are normalized to:
     * - uid
     * - provider
     * - profile
     * - last_login
     * - created
     */
    abstract public function get_credentials($user_id, $key = 'id'): array;

    /**
     * List all users that have the given role name.
     *
     * @param string $roleName
     * @return array<int,array<string,mixed>>
     */
    abstract public function get_users_by_role($roleName): array;

    /**
     * List all available role names.
     *
     * @return array<int,string>
     */
    abstract public function get_roles(): array;

    /**
     * Inserts a new account on $userid, or update the existing one
     *
     * @param $userid
     * @param $provider
     * @param $uid
     * @param null $profile
     * @return bool
     * @throws \Exception
     */
    abstract public function update_credential($userid, $provider, $uid, $profile = null);

    /**
     * Trusted OAuth integration hook, called only after successful provider
     * proof and explicit user consent. Atomically create/upgrade a credential
     * already owned by this user and mark it verified. Never claim a credential
     * already owned by another account or leave a partial unverified identity.
     *
     * Custom providers must implement this atomically to support OAuth linking.
     * This is NOT an unauthenticated credential-management endpoint.
     */
    public function link_verified_credential(
        int|string $userid,
        string $provider,
        string $uid,
        mixed $profile = null
    ): void {
        throw new \LogicException('Atomic verified-credential linking is not supported by this provider');
    }

    abstract public function create_credential($userid, string $provider, string $uid, mixed $profile = null): array;

    abstract public function rename_credential(
        $userid,
        string $provider,
        string $uid,
        string $newProvider,
        string $newUid
    ): array;

    abstract public function delete_credential($userid, string $provider, string $uid): bool;

    /**
     * Issue a one-time verification token for exactly one unverified credential.
     * The returned secret must be delivered out of band by trusted application code.
     */
    abstract public function issue_credential_token($userid, string $provider, string $uid): string;

    /**
     * Redeem a token for one provider/UID; other credentials stay unchanged.
     */
    abstract public function verify_credential_token(string $provider, string $uid, string $token): bool;

    /**
     * Trusted integration hook: use only after independent provider proof
     * (for example, a validated OAuth callback for this provider and UID).
     */
    abstract public function mark_credential_verified($userid, string $provider, string $uid): void;

}
