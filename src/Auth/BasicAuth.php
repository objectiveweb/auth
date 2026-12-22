<?php

namespace Objectiveweb\Auth;

use Objectiveweb\DB\Collection;

/**
 * In-memory reference implementation of the Auth provider contract.
 *
 * For tests, examples and provider development only; not a production backend.
 */
class BasicAuth extends \Objectiveweb\Auth
{
    private array $users = [];
    private array $credentials = [];
    private array $invitedUsers = [];
    private int $nextId = 1;

    public function __construct(array $passwd = [], array $params = [])
    {
        $defaults = [
            'table' => 'basic_user',
        ];
        parent::__construct(array_merge($defaults, $params));

        foreach ($passwd as $uid => $password) {
            if (is_array($password)) {
                $row = $password;
                $candidateUid = $row['uid'] ?? (is_string($uid) ? $uid : null);
                if (empty($candidateUid)) {
                    continue;
                }
                $this->register($candidateUid, $row[$this->params['password']] ?? null, $row);
                continue;
            }

            if (!is_string($uid)) {
                continue;
            }

            $this->register($uid, (string) $password);
        }
    }

    public function query($params = array(), $operator = "OR"): Collection
    {
        $page = max(0, (int) ($params['page'] ?? 0));
        $size = max(1, (int) ($params['size'] ?? 20));
        $sort = (string) ($params['sort'] ?? ($this->params['id'] . ' ASC'));
        $q = trim((string) ($params['q'] ?? ''));
        $role = trim((string) ($params['role'] ?? ''));
        $status = trim((string) ($params['status'] ?? ''));
        unset($params['page'], $params['size'], $params['sort'], $params['q'], $params['role'], $params['status']);

        $matches = [];
        foreach ($this->users as $row) {
            if (!$this->matchesFilters($row, $params, $operator)) {
                continue;
            }

            $credentials = $this->get_credentials($row[$this->params['id']]);
            if ($q !== '') {
                $haystack = strtolower(implode(' ', array_merge(
                    [(string) ($row['name'] ?? ''), (string) ($row[$this->params['id']] ?? '')],
                    array_map(fn (array $credential): string => (string) $credential['uid'], $credentials)
                )));
                if (!str_contains($haystack, strtolower($q))) {
                    continue;
                }
            }
            $roles = is_array($row[$this->params['roles']] ?? null) ? $row[$this->params['roles']] : [];
            if ($role === 'unassigned' && $roles !== []) {
                continue;
            }
            if ($role !== '' && $role !== 'unassigned' && !in_array($role, $roles, true)) {
                continue;
            }
            if ($status === 'active' && !$this->is_active($row)) {
                continue;
            }
            if ($status === 'suspended' && $this->is_active($row)) {
                continue;
            }
            $public = $this->sanitize_user($row);
            $public['credentials'] = $credentials;
            $matches[] = $public;
        }

        [$sortField, $sortDirection] = array_pad(preg_split('/\s+/', trim($sort), 2), 2, 'ASC');
        usort($matches, static function (array $a, array $b) use ($sortField, $sortDirection): int {
            $comparison = ($a[$sortField] ?? null) <=> ($b[$sortField] ?? null);
            return strtoupper($sortDirection) === 'DESC' ? -$comparison : $comparison;
        });

        $total = count($matches);
        $start = $page * $size;
        $slice = array_slice($matches, $start, $size);

        return new Collection(
            $slice,
            $start,
            $start + count($slice) - 1,
            $total
        );
    }

    public function get($user_id, $key = 'id')
    {
        $resolved = $this->resolveUserId($user_id, $key);
        if ($resolved === null || !isset($this->users[$resolved])) {
            throw new UserException("User `$user_id` not found", 404);
        }

        return $this->users[$resolved];
    }

    public function register($uid, $password = null, $data = array(), bool $invite = false)
    {
        return $this->registerInternal($uid, $password, $data, $invite, false);
    }

    public function register_verified_credential(array $data): array
    {
        return $this->registerInternal($data, null, [], false, true);
    }

    private function registerInternal($uid, $password, array $data, bool $invite, bool $verified): array
    {
        if (is_array($uid)) {
            $data = array_merge($uid, $data);
            $uid = $data['uid'] ?? null;
            $password = $data[$this->params['password']] ?? null;
            unset($data['uid'], $data[$this->params['password']]);
        }

        if (empty($uid)) {
            throw new UserException('Missing uid', 400);
        }
        if ($invite) {
            if (is_string($password) && $password !== '') {
                throw new UserException('Invitations require passwordless registration', 400);
            }
            $this->requireInvitationCallback();
        }

        $provider = $data['provider'] ?? 'local';
        $profile = $data['profile'] ?? null;
        unset($data['provider'], $data['profile']);
        if ($verified && ($provider === 'local' || $password !== null)) {
            throw new UserException('Verified registration requires an external passwordless identity', 400);
        }

        if ($this->get_credential($provider, $uid)) {
            throw new UserException("User `$uid` already exists", 409);
        }

        $idField = $this->params['id'];
        $userId = $data[$idField] ?? $this->nextId++;
        // Respect explicit numeric IDs used by test fixtures without reusing them.
        if (is_int($userId) || (is_string($userId) && ctype_digit($userId))) {
            $this->nextId = max($this->nextId, (int) $userId + 1);
        }

        $record = $data;
        $record[$idField] = $userId;
        $record['uid'] = $uid;
        if (is_string($this->params['disabled_at']) && $this->params['disabled_at'] !== '') {
            $record[$this->params['disabled_at']] = $record[$this->params['disabled_at']] ?? null;
        }

        if ($password !== null && $password !== '') {
            $record[$this->params['password']] = self::hash($password);
        } elseif (!array_key_exists($this->params['password'], $record)) {
            $record[$this->params['password']] = null;
        }

        if (!isset($record['name'])) {
            $parts = explode('@', (string) $uid, 2);
            $record['name'] = $parts[0];
        }

        $this->users[$userId] = $record;
        try {
            $this->update_credential($userId, $provider, $uid, $profile);
            $this->credentials[$provider][$uid]['last_login'] = null;
            if ($verified) {
                $this->credentials[$provider][$uid]['verified_at'] = date('Y-m-d H:i:s');
            }
            if ($invite) {
                $this->invite($userId);
            }
        } catch (\Throwable $exception) {
            // Roll back the new in-memory identity on invitation failure.
            unset($this->users[$userId], $this->credentials[$provider][$uid], $this->invitedUsers[$userId]);
            if (($this->credentials[$provider] ?? []) === []) {
                unset($this->credentials[$provider]);
            }
            throw $exception;
        }

        return $this->sanitize_user($record);
    }

    public function passwd($user_id, $password, $key = 'id')
    {
        $resolved = $this->resolveUserId($user_id, $key);
        if ($resolved === null || !isset($this->users[$resolved])) {
            throw new UserException('User not found', 404);
        }

        $changes = [$this->params['password'] => self::hash($password)];
        $tokenField = $this->params['token'];
        if (is_string($tokenField) && $tokenField !== '') {
            $changes[$tokenField] = null;
            $expiresField = $this->params['token_expires_field'];
            if (is_string($expiresField) && $expiresField !== '') {
                $changes[$expiresField] = null;
            }
        }

        // Apply password replacement and reset-token revocation together.
        $this->users[$resolved] = array_replace($this->users[$resolved], $changes);
        unset($this->invitedUsers[$resolved]);
        return true;
    }

    public function passwd_reset($token, $password)
    {
        $tokenField = $this->params['token'];
        if (empty($tokenField)) {
            throw new UserException('Token support is disabled', 400);
        }

        foreach ($this->users as $userId => $user) {
            $hash = (string) ($user[$tokenField] ?? '');
            if ($hash === '' || !password_verify($token, $hash)) {
                continue;
            }
            $expiresField = $this->params['token_expires_field'];
            if (
                is_string($expiresField)
                && $expiresField !== ''
                && !empty($user[$expiresField])
                && strtotime((string) $user[$expiresField]) < time()
            ) {
                continue;
            }

            $recipient = null;
            if (isset($this->invitedUsers[$userId])) {
                $recipient = $this->invitationRecipientForToken($token, $this->get_credentials($userId));
                if ($recipient === null) {
                    throw new UserException('Hash not found', 404);
                }
            }

            $this->users[$userId][$this->params['password']] = self::hash($password);
            $this->users[$userId][$tokenField] = null;
            unset($this->invitedUsers[$userId]);
            if (is_string($expiresField) && $expiresField !== '') {
                $this->users[$userId][$expiresField] = null;
            }

            if ($recipient !== null) {
                $credential = &$this->credentials[$recipient['provider']][$recipient['uid']];
                $credential['verified_at'] ??= date('Y-m-d H:i:s');
            }

            return $this->sanitize_user($this->users[$userId]);
        }

        throw new UserException('Hash not found', 404);
    }

    public function update($user_id, array $data, $key = 'id')
    {
        $resolved = $this->resolveUserId($user_id, $key);
        if ($resolved === null || !isset($this->users[$resolved])) {
            throw new UserException('User not found', 404);
        }

        unset($data[$this->params['id']], $data[$this->params['password']]);
        if ($this->params['token']) {
            unset($data[$this->params['token']]);
        }

        foreach ($data as $field => $value) {
            $this->users[$resolved][$field] = $value;
        }
    }

    public function delete($user_id)
    {
        $resolved = $this->resolveUserId($user_id, $this->params['id']);
        if ($resolved === null || !isset($this->users[$resolved])) {
            throw new UserException('User not found', 404);
        }

        if ($this->check()) {
            $current = $this->user();
            if (($current[$this->params['id']] ?? null) == $resolved) {
                throw new \Exception('Cannot delete yourself!');
            }
        }

        $guard = $this->params['deletion_guard_callback'];
        if (is_callable($guard)) {
            $result = call_user_func($guard, $resolved);
            if ($result === false || is_string($result)) {
                throw new UserException(
                    is_string($result) ? $result : 'User has application history',
                    409
                );
            }
        }

        $this->audit('user.deleted', $resolved);
        unset($this->users[$resolved], $this->invitedUsers[$resolved]);
        foreach ($this->credentials as $provider => $records) {
            foreach ($records as $uid => $credential) {
                if (($credential['user_id'] ?? null) == $resolved) {
                    unset($this->credentials[$provider][$uid]);
                }
            }
            if (empty($this->credentials[$provider])) {
                unset($this->credentials[$provider]);
            }
        }

        return true;
    }

    public function update_token($user_id)
    {
        return $this->storeResetToken($user_id, self::hash());
    }

    protected function issueInvitationToken(int|string $userId, array &$credentials): string
    {
        $credentials = $this->get_credentials($userId);
        $recipient = $this->invitationRecipient($credentials);
        if ($recipient === null) {
            return $this->update_token($userId);
        }

        $credentials = [$recipient];

        return $this->storeResetToken($userId, $this->createInvitationToken($recipient));
    }

    private function storeResetToken($user_id, string $token): string
    {
        $resolved = $this->resolveUserId($user_id, $this->params['id']);
        if ($resolved === null || !isset($this->users[$resolved])) {
            throw new UserException('Token not found', 404);
        }

        $tokenField = $this->params['token'];
        if (empty($tokenField)) {
            throw new UserException('Token support is disabled', 400);
        }

        $this->users[$resolved][$tokenField] = self::hash($token);
        if (str_starts_with($token, self::INVITATION_TOKEN_PREFIX)) {
            $this->invitedUsers[$resolved] = true;
        } else {
            unset($this->invitedUsers[$resolved]);
        }
        $expiresField = $this->params['token_expires_field'];
        if (is_string($expiresField) && $expiresField !== '') {
            $this->users[$resolved][$expiresField] = date(
                'Y-m-d H:i:s',
                time() + max(60, (int) $this->params['token_ttl'])
            );
        }
        return $token;
    }

    public function get_credential($provider, $accountid)
    {
        return $this->credentials[$provider][$accountid] ?? false;
    }

    public function get_credentials($user_id, $key = 'id'): array
    {
        $user = $this->get($user_id, $key);
        $resolvedUserId = $user[$this->params['id']] ?? null;
        $result = [];

        foreach ($this->credentials as $provider => $records) {
            foreach ($records as $uid => $credential) {
                if (($credential['user_id'] ?? null) != $resolvedUserId) {
                    continue;
                }

                $profile = $credential['profile'] ?? null;
                if (is_string($profile) && $profile !== '') {
                    $decoded = json_decode($profile, true);
                    $profile = is_array($decoded) ? $decoded : $profile;
                }

                if (is_array($profile) && isset($profile['_auth']) && is_array($profile['_auth'])) {
                    unset($profile['_auth']['token']);
                }

                $result[] = [
                    'uid' => $uid,
                    'provider' => $provider,
                    'profile' => $profile,
                    'verified_at' => $credential['verified_at'] ?? null,
                    'last_login' => $credential['last_login'] ?? null,
                    'created' => $credential['created'] ?? null,
                ];
            }
        }

        usort($result, function (array $a, array $b): int {
            return [$a['provider'], $a['uid']] <=> [$b['provider'], $b['uid']];
        });

        return $result;
    }

    public function get_users_by_role($roleName): array
    {
        $roleField = $this->params['roles'];
        $matches = [];

        foreach ($this->users as $user) {
            $roles = $user[$roleField] ?? [];
            if (!is_array($roles) || !in_array($roleName, $roles, true)) {
                continue;
            }

            $matches[] = $this->sanitize_user($user);
        }

        return $matches;
    }

    public function get_roles(): array
    {
        $roleField = $this->params['roles'];
        $roles = [];

        foreach ($this->users as $user) {
            $userRoles = $user[$roleField] ?? [];
            if (!is_array($userRoles)) {
                continue;
            }

            foreach ($userRoles as $role) {
                if (!is_string($role) || $role === '') {
                    continue;
                }
                $roles[$role] = true;
            }
        }

        $result = array_keys($roles);
        sort($result, SORT_STRING);
        return $result;
    }

    public function update_credential($userid, $provider, $uid, $profile = null)
    {
        $existing = $this->get_credential($provider, $uid);
        if ($existing && ($existing['user_id'] ?? null) != $userid) {
            throw new UserException('Credential already registered', 409);
        }
        if (is_array($profile)) {
            $profile = json_encode($profile);
        }

        $created = $this->credentials[$provider][$uid]['created'] ?? date('Y-m-d H:i:s');
        $updates = [
            'user_id' => $userid,
            'provider' => $provider,
            'uid' => $uid,
            'last_login' => date('Y-m-d H:i:s'),
            'created' => $created,
        ];
        // A null profile means "leave unchanged", as in DBAuth. Password
        // login passes null here and must not erase stored provider metadata.
        if ($profile !== null) {
            $updates['profile'] = $profile;
        }

        $this->credentials[$provider][$uid] = array_merge([
            'token' => null,
            'token_expires_at' => null,
            'verified_at' => null,
            'profile' => null,
        ], $existing ?: [], $updates);

        return true;
    }

    public function link_verified_credential(
        int|string $userid,
        string $provider,
        string $uid,
        mixed $profile = null
    ): void {
        if (trim($provider) === '' || trim($uid) === '' || $provider === 'local') {
            throw new UserException('An external provider and uid are required', 400);
        }
        $user = $this->get($userid);
        if (!$this->is_active($user)) {
            throw new UserException('Account suspended', 403);
        }
        $existing = $this->get_credential($provider, $uid);
        if ($existing && (string) $existing['user_id'] !== (string) $userid) {
            throw new UserException('Credential already registered', 409);
        }

        // Compute the entire record before replacing the in-memory credential.
        // No intermediate unverified identity is observable or left behind.
        $now = date('Y-m-d H:i:s');
        $credential = array_merge([
            'user_id' => $userid,
            'provider' => $provider,
            'uid' => $uid,
            'profile' => null,
            'created' => $now,
            'verified_at' => null,
        ], $existing ?: [], [
            'verified_at' => ($existing['verified_at'] ?? null) ?: $now,
            'last_login' => $now,
            'token' => null,
            'token_expires_at' => null,
        ]);
        if ($profile !== null) {
            $credential['profile'] = is_array($profile) ? json_encode($profile) : $profile;
        }
        $this->credentials[$provider][$uid] = $credential;
    }

    public function issue_credential_token($userid, string $provider, string $uid): string
    {
        if (!in_array($provider, (array) $this->params['credential_token_providers'], true)) {
            throw new UserException('Provider does not support out-of-band verification', 400);
        }
        $credential = $this->get_credential($provider, $uid);
        if (!$credential || ($credential['user_id'] ?? null) != $userid) {
            throw new UserException('Credential not found', 404);
        }
        if (!empty($credential['verified_at'])) {
            throw new UserException('Credential already verified', 409);
        }

        $secret = bin2hex(random_bytes(32));
        $this->credentials[$provider][$uid]['token'] = hash('sha256', $secret);
        $this->credentials[$provider][$uid]['token_expires_at'] = date(
            'Y-m-d H:i:s',
            time() + max(60, (int) ($this->params['credential_token_ttl'] ?? 3600))
        );
        return $secret;
    }

    public function verify_credential_token(string $provider, string $uid, string $token): bool
    {
        if (!in_array($provider, (array) $this->params['credential_token_providers'], true)) {
            return false;
        }
        $credential = $this->get_credential($provider, $uid);
        if ($token === '' || !$credential || !empty($credential['verified_at'])) {
            return false;
        }
        $digest = $credential['token'] ?? null;
        $expires = $credential['token_expires_at'] ?? null;
        if (!is_string($digest) || !is_string($expires)
            || $expires <= date('Y-m-d H:i:s')
            || !hash_equals($digest, hash('sha256', $token))) {
            return false;
        }

        $this->credentials[$provider][$uid]['verified_at'] = date('Y-m-d H:i:s');
        $this->credentials[$provider][$uid]['token'] = null;
        $this->credentials[$provider][$uid]['token_expires_at'] = null;
        return true;
    }

    public function mark_credential_verified($userid, string $provider, string $uid): void
    {
        $credential = $this->get_credential($provider, $uid);
        if (!$credential || ($credential['user_id'] ?? null) != $userid) {
            throw new UserException('Credential not found', 404);
        }
        $this->credentials[$provider][$uid]['verified_at'] = ($credential['verified_at'] ?? null) ?: date('Y-m-d H:i:s');
        $this->credentials[$provider][$uid]['token'] = null;
        $this->credentials[$provider][$uid]['token_expires_at'] = null;
    }

    public function create_credential($userid, string $provider, string $uid, mixed $profile = null): array
    {
        $this->get($userid);
        $provider = trim($provider);
        $uid = trim($uid);
        if ($provider === '' || $uid === '') {
            throw new UserException('Provider and uid are required', 400);
        }
        if ($this->get_credential($provider, $uid)) {
            throw new UserException('Credential already registered', 409);
        }
        $this->update_credential($userid, $provider, $uid, $profile);
        $this->credentials[$provider][$uid]['last_login'] = null;
        return $this->get_credential($provider, $uid);
    }

    public function rename_credential(
        $userid,
        string $provider,
        string $uid,
        string $newProvider,
        string $newUid
    ): array {
        $credential = $this->get_credential($provider, $uid);
        if (!$credential || ($credential['user_id'] ?? null) != $userid) {
            throw new UserException('Credential not found', 404);
        }

        $newProvider = trim($newProvider);
        $newUid = trim($newUid);
        if ($newProvider === '' || $newUid === '') {
            throw new UserException('Provider and uid are required', 400);
        }

        $duplicate = $this->get_credential($newProvider, $newUid);
        if (
            ($provider !== $newProvider || $uid !== $newUid)
            && $duplicate
        ) {
            throw new UserException('Credential already registered', 409);
        }

        unset($this->credentials[$provider][$uid]);
        if (isset($this->credentials[$provider]) && $this->credentials[$provider] === []) {
            unset($this->credentials[$provider]);
        }

        $credential['provider'] = $newProvider;
        $credential['uid'] = $newUid;
        if ($provider !== $newProvider || $uid !== $newUid) {
            $credential['verified_at'] = null;
            $this->revokeInvitationToken($userid);
        }
        $credential['token'] = null;
        $credential['token_expires_at'] = null;
        $this->credentials[$newProvider][$newUid] = $credential;

        return $this->get_credential($newProvider, $newUid);
    }

    public function delete_credential($userid, string $provider, string $uid): bool
    {
        $credential = $this->get_credential($provider, $uid);
        if (!$credential || ($credential['user_id'] ?? null) != $userid) {
            throw new UserException('Credential not found', 404);
        }
        if (count($this->get_credentials($userid)) <= 1) {
            throw new UserException('A user must have at least one credential', 409);
        }
        unset($this->credentials[$provider][$uid]);
        $this->revokeInvitationToken($userid);

        return true;
    }

    private function revokeInvitationToken($userId): void
    {
        $field = $this->params['token'];
        if (empty($field) || !isset($this->invitedUsers[$userId])) {
            return;
        }

        unset($this->invitedUsers[$userId]);
        $this->users[$userId][$field] = null;
        $expiresField = $this->params['token_expires_field'];
        if (is_string($expiresField) && $expiresField !== '') {
            $this->users[$userId][$expiresField] = null;
        }
    }


    private function resolveUserId(mixed $value, string $key): int|string|null
    {
        if ($key === 'id' || $key === $this->params['id']) {
            return $value;
        }

        if ($key === 'uid') {
            foreach ($this->params['login_providers'] as $provider) {
                $credential = $this->get_credential($provider, $value);
                if (!empty($credential['user_id'])) {
                    return $credential['user_id'];
                }
            }

            return null;
        }

        foreach ($this->users as $id => $user) {
            if (($user[$key] ?? null) == $value) {
                return $id;
            }
        }

        return null;
    }

    private function matchesFilters(array $row, array $filters, string $operator): bool
    {
        if (empty($filters)) {
            return true;
        }

        $matches = [];
        foreach ($filters as $field => $value) {
            $rowValue = $row[$field] ?? null;
            if (is_string($value) && str_contains($value, '%')) {
                $pattern = '/^' . str_replace('%', '.*', preg_quote($value, '/')) . '$/i';
                $matches[] = (bool) preg_match($pattern, (string) $rowValue);
                continue;
            }
            $matches[] = ($rowValue == $value);
        }

        if (strtoupper($operator) === 'AND') {
            return !in_array(false, $matches, true);
        }

        return in_array(true, $matches, true);
    }

}
