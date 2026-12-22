<?php

namespace Objectiveweb\Auth;

use Objectiveweb\DB;
use Objectiveweb\DB\Collection;
use Objectiveweb\DB\Exception\NotFoundException;
use Objectiveweb\DB\Table;

class DBAuth extends \Objectiveweb\Auth
{
    public array $params;
    private Table $userTable;

    public function __construct(private DB $db, array $params = [])
    {
        $defaults = [
            'table' => 'user',
            'created' => 'created',
            'last_login' => null,
            'credentials_table' => 'user_credentials',
            'credentials_last_login' => 'last_login',
            'credentials_created' => 'created',
            'credential_token_ttl' => 3600,
            'uuid' => 'uuid',
            'roles_table' => 'role',
            'user_roles_table' => 'user_roles',
            'user_roles_user_id' => 'user_id',
            'user_roles_role_id' => 'role_id',
            'role_id' => 'id',
            'role_name' => 'name',
            'relations' => [],
        ];

        parent::__construct(array_merge($defaults, $params));
        $this->userTable = $this->db->table(
            (string) $this->params['table'],
            ['pk' => (string) $this->params['id']]
        );
        $this->assertRoleConfig();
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

        $userTableName = (string) $this->params['table'];
        $userIdField = (string) $this->params['id'];

        [$sortField, $sortDirection] = array_pad(preg_split('/\s+/', trim($sort), 2), 2, 'ASC');
        $sortDirection = strtoupper($sortDirection);
        if (!in_array($sortDirection, ['ASC', 'DESC'], true)) {
            throw new \InvalidArgumentException('Invalid sort direction');
        }

        $where = [];
        $candidateIds = null;
        $operator = strtoupper((string) $operator);

        if ($params !== []) {
            if ($operator === 'AND') {
                foreach ($params as $key => $value) {
                    if ($key === 'uid') {
                        $credential = $this->get_credential('local', $value);
                        $candidateIds = $this->intersectUserIds(
                            $candidateIds,
                            $credential && isset($credential['user_id']) ? [$credential['user_id']] : []
                        );
                        continue;
                    }

                    $where[(string) $key] = $value;
                }
            } else {
                $filterIds = [];
                foreach ($params as $key => $value) {
                    if ($key === 'uid') {
                        $credential = $this->get_credential('local', $value);
                        if ($credential && isset($credential['user_id'])) {
                            $filterIds[] = $credential['user_id'];
                        }
                        continue;
                    }

                    // Table::select() also issues a COUNT query. For OR candidate
                    // discovery we only need IDs, so keep this as a low-level scan.
                    $rows = $this->db->select(
                        $userTableName,
                        [(string) $key => $value],
                        ['fields' => [$userIdField]]
                    )->all();
                    foreach ($rows as $row) {
                        if (array_key_exists($userIdField, $row)) {
                            $filterIds[] = $row[$userIdField];
                        }
                    }
                }
                $candidateIds = $this->intersectUserIds($candidateIds, $filterIds);
            }
        }

        if ($q !== '') {
            $searchIds = [];
            // Same rationale as above: this is candidate-ID discovery, not the
            // paginated user query itself.
            $nameRows = $this->db->select(
                $userTableName,
                ['name' => '%' . $q . '%'],
                ['fields' => [$userIdField]]
            )->all();
            foreach ($nameRows as $row) {
                if (array_key_exists($userIdField, $row)) {
                    $searchIds[] = $row[$userIdField];
                }
            }

            if (ctype_digit($q)) {
                $idRow = $this->db->select(
                    $userTableName,
                    [$userIdField => $q],
                    ['fields' => [$userIdField], 'limit' => 1]
                )->fetch();
                if ($idRow && array_key_exists($userIdField, $idRow)) {
                    $searchIds[] = $idRow[$userIdField];
                }
            }

            $credentialRows = $this->db->select(
                (string) $this->params['credentials_table'],
                ['uid' => '%' . $q . '%'],
                ['fields' => ['user_id']]
            )->all();
            foreach ($credentialRows as $row) {
                if (array_key_exists('user_id', $row)) {
                    $searchIds[] = $row['user_id'];
                }
            }

            $candidateIds = $this->intersectUserIds($candidateIds, $searchIds);
        }

        if ($role !== '') {
            if (!$this->rolesEnabled()) {
                if ($role !== 'unassigned') {
                    $candidateIds = $this->intersectUserIds($candidateIds, []);
                }
            } elseif ($role === 'unassigned') {
                $assigned = $this->db->select(
                    (string) $this->params['user_roles_table'],
                    null,
                    ['fields' => [(string) $this->params['user_roles_user_id']]]
                )->all();
                $assignedIds = array_values(array_unique(array_map(
                    fn (array $row): mixed => $row[(string) $this->params['user_roles_user_id']] ?? null,
                    $assigned
                )));
                $assignedIds = array_values(array_filter($assignedIds, fn (mixed $id): bool => $id !== null));
                if ($assignedIds !== []) {
                    $where['!' . $userIdField] = $assignedIds;
                }
            } else {
                $roleRow = $this->db->select(
                    (string) $this->params['roles_table'],
                    [(string) $this->params['role_name'] => $role],
                    ['fields' => [(string) $this->params['role_id']], 'limit' => 1]
                )->fetch();

                $roleUserIds = [];
                if ($roleRow && array_key_exists((string) $this->params['role_id'], $roleRow)) {
                    $memberships = $this->db->select(
                        (string) $this->params['user_roles_table'],
                        [(string) $this->params['user_roles_role_id'] => $roleRow[(string) $this->params['role_id']]],
                        ['fields' => [(string) $this->params['user_roles_user_id']]]
                    )->all();
                    foreach ($memberships as $membership) {
                        $id = $membership[(string) $this->params['user_roles_user_id']] ?? null;
                        if ($id !== null) {
                            $roleUserIds[] = $id;
                        }
                    }
                }
                $candidateIds = $this->intersectUserIds($candidateIds, $roleUserIds);
            }
        }

        if ($status !== '') {
            $disabledField = $this->params['disabled_at'];
            if (!is_string($disabledField) || $disabledField === '') {
                if ($status === 'suspended') {
                    $candidateIds = $this->intersectUserIds($candidateIds, []);
                }
            } elseif ($status === 'active') {
                $where[$disabledField] = null;
            } elseif ($status === 'suspended') {
                $where['!' . $disabledField] = null;
            }
        }

        if ($candidateIds !== null) {
            if ($candidateIds === []) {
                return new Collection([], $page * $size, ($page * $size) - 1, 0);
            }

            if (array_key_exists($userIdField, $where)) {
                $requestedIds = is_array($where[$userIdField])
                    ? $where[$userIdField]
                    : [$where[$userIdField]];
                $candidateIds = $this->intersectUserIds($candidateIds, $requestedIds);
                if ($candidateIds === []) {
                    return new Collection([], $page * $size, ($page * $size) - 1, 0);
                }
            }
            $where[$userIdField] = $candidateIds;
        }

        $start = $page * $size;
        $collection = $this->userTable->select(
            $where,
            [
                'sort' => [$sortField, $sortDirection],
                'range' => [$start, $start + $size - 1],
            ]
        );

        foreach ($collection as &$row) {
            $hydrated = $this->hydrateUserRow($row);
            $hydrated['credentials'] = $this->get_credentials($hydrated[$userIdField]);
            $row = $this->sanitize_user($hydrated);
        }
        unset($row);

        return $collection;
    }

    public function get($user_id, $key = 'id')
    {
        $column = (string) ($this->params[$key] ?? $key);

        if ($column === (string) $this->params['id']) {
            try {
                $row = $this->userTable->get($user_id);
            } catch (NotFoundException) {
                throw new UserException('User not found', 404);
            }
        } else {
            $rows = $this->userTable->select(
                [$column => $user_id],
                ['range' => [0, 0]]
            );
            if (count($rows) === 0) {
                throw new UserException('User not found', 404);
            }
            $row = $rows[0];
        }

        return $this->hydrateUserRow($row);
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

        $provider = empty($data['provider']) ? 'local' : $data['provider'];
        unset($data['provider']);
        if ($verified && ($provider === 'local' || $password !== null)) {
            throw new UserException('Verified registration requires an external passwordless identity', 400);
        }

        $credential = $this->get_credential($provider, $uid);
        if (!empty($credential)) {
            $ex = new UserException('Credential already registered', 409);
            $ex->setUser($this->sanitize_user($this->get($credential['user_id'])));
            throw $ex;
        }

        if (empty($data['name'])) {
            [$name] = explode('@', (string) $uid, 2);
            $data['name'] = $name;
        }

        $profile = !empty($data['profile']) ? json_encode($data['profile']) : null;
        unset($data['profile']);

        $roleField = $this->params['roles'];
        $syncRoles = array_key_exists($roleField, $data);
        $roles = ($syncRoles && is_array($data[$roleField])) ? $data[$roleField] : [];
        unset($data[$roleField]);
        if ($syncRoles && !$this->rolesEnabled()) {
            throw new \InvalidArgumentException('Role sync requested but role tables are disabled');
        }

        $fields = [];
        foreach ($data as $key => $value) {
            $fields[$key] = is_array($value) ? json_encode($value) : $value;
        }

        if (!empty($this->params['uuid'])) {
            unset($fields[$this->params['uuid']]);
            $fields[$this->params['uuid']] = $this->uuidV4();
        }

        if ($password) {
            $fields[$this->params['password']] = self::hash($password);
        }

        if ($this->params['token']) {
            $fields[$this->params['token']] = null;
        }

        if ($this->params['created']) {
            $fields[$this->params['created']] = date('Y-m-d H:i:s');
        }

        return $this->db->transaction(function () use ($uid, $provider, $profile, $fields, $syncRoles, $roles, $invite, $verified): array {
            if ($syncRoles) {
                $this->resolveRoleIds($roles);
            }
            $inserted = $this->userTable->insert($fields);
            $idField = (string) $this->params['id'];
            $id = $inserted[$idField] ?? null;
            if ($id === null || $id === '') {
                throw new \Exception('Could not create user');
            }

            $userId = ctype_digit((string) $id) ? (int) $id : $id;
            $fields[$idField] = $userId;

            $credentialPayload = [
                'user_id' => $userId,
                'provider' => $provider,
                'uid' => $uid,
                'profile' => $profile,
            ];
            // The OAuth subject has already been independently proven.
            // Persist verification in the same transaction and INSERT as the
            // user and credential, never in a separate post-commit UPDATE.
            if ($verified) {
                $credentialPayload['verified_at'] = date('Y-m-d H:i:s');
            }

            if (!empty($this->params['credentials_last_login'])) {
                $credentialPayload[$this->params['credentials_last_login']] = null;
            }
            if (!empty($this->params['credentials_created'])) {
                $credentialPayload[$this->params['credentials_created']] = date('Y-m-d H:i:s');
            }

            $this->db->insert($this->params['credentials_table'], $credentialPayload);

            if ($syncRoles) {
                $this->syncUserRoles($userId, $roles);
            }
            if ($invite) {
                // Roll back user, credential and setup token if delivery fails.
                $this->invite($userId);
            }

            return $this->sanitize_user($this->get($userId));
        });
    }

    public function passwd($user_id, $password, $key = 'id')
    {
        $column = $this->params[$key] ?? $key;
        $payload = [$this->params['password'] => self::hash($password)];

        // Changing a password must also revoke outstanding reset links.
        // Commit all fields in one UPDATE so a concurrent token redemption
        // cannot later overwrite the newly chosen password.
        $tokenField = $this->params['token'];
        if (is_string($tokenField) && $tokenField !== '') {
            $payload[$tokenField] = null;
            $expiresField = $this->params['token_expires_field'];
            if (is_string($expiresField) && $expiresField !== '') {
                $payload[$expiresField] = null;
            }
        }

        $updated = $this->userTable->update(
            [$column => $user_id],
            $payload
        )['updated'];

        if ($updated !== 1) {
            throw new UserException('User not found', 404);
        }

        return true;
    }

    public function passwd_reset($token, $password)
    {
        if (empty($this->params['token'])) {
            throw new UserException('Token support is disabled', 400);
        }

        $user = $this->findUserByResetToken((string) $token);
        if ($user === null) {
            throw new UserException('Hash not found', 404);
        }

        $payload = [
            $this->params['password'] => self::hash($password),
            $this->params['token'] => null,
        ];
        $tokenExpiresField = $this->params['token_expires_field'];
        if (is_string($tokenExpiresField) && $tokenExpiresField !== '') {
            $payload[$tokenExpiresField] = null;
        }

        // The password change and token consumption must be one atomic
        // compare-and-swap. Checking the token with SELECT alone is not
        // enough: two requests can both read the same valid token.
        $where = [
            (string) $this->params['id'] => $user[$this->params['id']],
            (string) $this->params['token'] => $this->resetTokenDigest((string) $token),
        ];
        if (is_string($tokenExpiresField) && $tokenExpiresField !== '') {
            // Also reject a concurrently replaced or invalidated expiry.
            $where[$tokenExpiresField] = $user[$tokenExpiresField];
            if ($user[$tokenExpiresField] <= date('Y-m-d H:i:s')) {
                throw new UserException('Hash not found', 404);
            }
        }

        // DB::update() uses the configured table prefix and returns the
        // affected row count. A competing redemption/rotation cannot match the
        // token predicate after the first request clears or replaces it.
        //
        // The expiry comparison above is not sufficient: the UPDATE may wait
        // for a row lock until after the token expires. Recheck the clock after
        // the write, while still in a transaction, so an expired redemption
        // rolls back both the password change and token consumption.
        return $this->db->transaction(function (DB $db) use (
            $payload, $where, $user, $tokenExpiresField, $token
        ): array {
            $updated = $db->update(
                (string) $this->params['table'],
                $payload,
                $where
            );

            if ($updated === 1 && str_starts_with((string) $token, self::INVITATION_TOKEN_PREFIX)) {
                $this->verifyInvitationRecipient($user[$this->params['id']], (string) $token);
            }

            if ($updated !== 1 || (
                is_string($tokenExpiresField)
                && $tokenExpiresField !== ''
                && $user[$tokenExpiresField] <= date('Y-m-d H:i:s')
            )) {
                throw new UserException('Hash not found', 404);
            }

            return $this->sanitize_user($this->get($user[$this->params['id']]));
        });
    }

    public function update($user_id, array $data, $key = 'id')
    {
        $column = $this->params[$key] ?? $key;

        unset($data[$this->params['id']], $data[$this->params['password']]);

        if ($this->params['token']) {
            unset($data[$this->params['token']]);
        }

        if ($this->params['created']) {
            unset($data[$this->params['created']]);
        }

        if ($this->params['last_login']) {
            unset($data[$this->params['last_login']]);
        }

        if (!empty($this->params['uuid'])) {
            unset($data[$this->params['uuid']]);
        }

        $roleField = $this->params['roles'];
        $syncRoles = array_key_exists($roleField, $data);
        $roles = ($syncRoles && is_array($data[$roleField])) ? $data[$roleField] : [];
        unset($data[$roleField]);
        if ($syncRoles && !$this->rolesEnabled()) {
            throw new \InvalidArgumentException('Role sync requested but role tables are disabled');
        }

        // Only updates that might remove an active administrator need the
        // shared lock; routine profile edits, promotions and activation don't.
        $disabledField = $this->params['disabled_at'];
        $removesAdminRole = $syncRoles && !in_array('admin', $roles, true);
        $suspendsAccount = is_string($disabledField) && $disabledField !== ''
            && !empty($data[$disabledField]);
        $needsAdminCheck = $this->rolesEnabled() && ($removesAdminRole || $suspendsAccount);

        // User fields, role definitions and memberships commit or roll back
        // together, including the final-active-admin safeguard.
        $this->db->transaction(function () use (
            $column, $user_id, $key, $data, $syncRoles, $roles, $needsAdminCheck
        ): void {
            if ($needsAdminCheck) {
                // All admin-removing DBAuth writes lock the same stable row.
                // A no-op UPDATE serializes them in MySQL/PostgreSQL, and
                // obtains SQLite's write lock without dialect-specific SQL.
                $roleName = (string) $this->params['role_name'];
                $this->db->update(
                    (string) $this->params['roles_table'],
                    [$roleName => 'admin'],
                    [$roleName => 'admin']
                );

                // Both the target and count must be loaded after the lock.
                $target = $this->get($user_id, $key);
                if (in_array('admin', (array) ($target[$this->params['roles']] ?? []), true)
                    && $this->is_active($target)) {
                    $activeAdmins = array_filter(
                        $this->get_users_by_role('admin'),
                        fn (array $user): bool => $this->is_active($user)
                    );
                    if (count($activeAdmins) <= 1) {
                        throw new UserException('Cannot remove or suspend the final active administrator', 409);
                    }
                }
            }

            if (!empty($data)) {
                foreach ($data as $k => $v) {
                    if (is_array($v)) {
                        $data[$k] = json_encode($v);
                    }
                }

                $this->userTable->update([$column => $user_id], $data);
            }

            if ($syncRoles) {
                $target = $this->get($user_id, $key);
                $this->resolveRoleIds($roles);
                $this->syncUserRoles($target[$this->params['id']], $roles);
            }
        });
    }

    public function delete($user_id)
    {
        if ($this->check()) {
            $user = $this->user();
            if (($user[$this->params['id']] ?? null) == $user_id) {
                throw new \Exception('Cannot delete yourself!');
            }
        }

        return $this->db->transaction(function () use ($user_id): bool {
            if ($this->rolesEnabled()) {
                // Serialize deletion with any demotion/suspension of an admin.
                $roleName = (string) $this->params['role_name'];
                $this->db->update(
                    (string) $this->params['roles_table'],
                    [$roleName => 'admin'],
                    [$roleName => 'admin']
                );

                $target = $this->get($user_id);
                if (in_array('admin', (array) ($target[$this->params['roles']] ?? []), true)
                    && $this->is_active($target)) {
                    $activeAdmins = array_filter(
                        $this->get_users_by_role('admin'),
                        fn (array $user): bool => $this->is_active($user)
                    );
                    if (count($activeAdmins) <= 1) {
                        throw new UserException('Cannot remove or suspend the final active administrator', 409);
                    }
                }
            }

            $guard = $this->params['deletion_guard_callback'];
            if (is_callable($guard)) {
                $result = call_user_func($guard, $user_id);
                if ($result === false || is_string($result)) {
                    throw new UserException(
                        is_string($result) ? $result : 'User has application history',
                        409
                    );
                }
            }
            $this->db->delete($this->params['credentials_table'], ['user_id' => $user_id]);
            if ($this->rolesEnabled()) {
                $this->db->delete(
                    $this->params['user_roles_table'],
                    [$this->params['user_roles_user_id'] => $user_id]
                );
            }
            foreach ((array) $this->params['relations'] as $relation) {
                // A relation used for authorization is not necessarily owned by Auth.
                // Only explicitly Auth-owned relation tables may be cleaned up here.
                if (!is_array($relation)
                    || ($relation['auth_owned'] ?? false) !== true
                    || empty($relation['table'])) {
                    continue;
                }
                if (!empty($relation['subject_key'])) {
                    $this->db->delete((string) $relation['table'], [(string) $relation['subject_key'] => $user_id]);
                }
                if (!empty($relation['target_key']) && ($relation['target_is_user'] ?? false)) {
                    $this->db->delete((string) $relation['table'], [(string) $relation['target_key'] => $user_id]);
                }
            }
            $this->audit('user.deleted', $user_id);
            $deleted = $this->userTable->delete($user_id);

            if ($deleted !== 1) {
                throw new UserException('User not found', 404);
            }

            return true;
        });
    }

    public function update_token($user_id)
    {
        return $this->storeResetToken($user_id, self::hash());
    }

    protected function issueInvitationToken(int|string $userId, array &$credentials): string
    {
        return $this->db->transaction(function () use ($userId, &$credentials): string {
            $this->lockCredentialOwner($userId);
            $credentials = $this->get_credentials($userId);
            $recipient = $this->invitationRecipient($credentials);
            if ($recipient === null) {
                return $this->update_token($userId);
            }

            $token = $this->storeResetToken($userId, $this->createInvitationToken($recipient));
            $credentials = [$recipient];

            return $token;
        });
    }

    private function verifyInvitationRecipient(int|string $userId, string $token): void
    {
        $recipient = $this->invitationRecipientForToken($token, $this->get_credentials($userId));
        if ($recipient === null) {
            throw new UserException('Hash not found', 404);
        }

        if (empty($recipient['verified_at'])) {
            $this->db->update($this->params['credentials_table'], [
                'verified_at' => date('Y-m-d H:i:s'),
            ], [
                'user_id' => $userId,
                'provider' => $recipient['provider'],
                'uid' => $recipient['uid'],
                'verified_at' => null,
            ]);
        }
    }

    private function storeResetToken(int|string $userId, string $token): string
    {
        if (empty($this->params['token'])) {
            throw new UserException('Token support is disabled', 400);
        }

        $payload = [$this->params['token'] => $this->resetTokenDigest($token)];
        $tokenExpiresField = $this->params['token_expires_field'];
        if (is_string($tokenExpiresField) && $tokenExpiresField !== '') {
            $ttl = max(60, (int) $this->params['token_ttl']);
            $payload[$tokenExpiresField] = date('Y-m-d H:i:s', time() + $ttl);
        }

        $updated = $this->userTable->update($userId, $payload)['updated'];

        if ($updated !== 1) {
            throw new UserException('Token not found', 404);
        }

        return $token;
    }

    public function get_credential($provider, $accountid)
    {
        $account = $this->db->select(
            $this->params['credentials_table'],
            [
                'provider' => $provider,
                'uid' => $accountid,
            ],
            ['limit' => 1]
        )->fetch();

        if (!$account) {
            return false;
        }

        if (!empty($account['profile'])) {
            $decoded = json_decode($account['profile'], true);
            $account['profile'] = is_array($decoded) ? $decoded : $account['profile'];
        }

        return $account;
    }

    public function update_credential($userid, $provider, $uid, $profile = null)
    {
        if (is_array($profile)) {
            $profile = json_encode($profile);
        }

        $data = [];
        if ($profile !== null) {
            $data['profile'] = $profile;
        }
        if (!empty($this->params['credentials_last_login'])) {
            $data[$this->params['credentials_last_login']] = date('Y-m-d H:i:s');
        }

        $existing = $this->get_credential($provider, $uid);
        if ($existing && ($existing['user_id'] ?? null) != $userid) {
            throw new UserException('Credential already registered', 409);
        }
        if ($existing) {
            if (empty($data)) {
                return true;
            }

            $this->db->update($this->params['credentials_table'], $data, [
                'provider' => $provider,
                'uid' => $uid,
            ]);

            return true;
        }

        $data = array_merge($data, [
            'user_id' => $userid,
            'provider' => $provider,
            'uid' => $uid,
        ]);
        if (!empty($this->params['credentials_created'])) {
            $data[$this->params['credentials_created']] = date('Y-m-d H:i:s');
        }

        $this->db->insert($this->params['credentials_table'], $data);
        return true;
    }

    /**
     * Atomically attach independently proven OAuth identity to an existing
     * account. The verified flag is written in the same INSERT/UPDATE as the
     * identity, so a failed write cannot leave a newly linked credential
     * unverified. Existing credentials may be upgraded only by their owner.
     */
    public function link_verified_credential(
        int|string $userid,
        string $provider,
        string $uid,
        mixed $profile = null
    ): void {
        if (trim($provider) === '' || trim($uid) === '' || $provider === 'local') {
            throw new UserException('An external provider and uid are required', 400);
        }

        $profileValue = is_array($profile) ? json_encode($profile) : $profile;
        $this->db->transaction(function (DB $db) use ($userid, $provider, $uid, $profileValue): void {
            // Serialize same-account linking and deletion with the stable user
            // row. This also ensures a deleted/suspended principal is refused.
            $idField = (string) $this->params['id'];
            $db->update(
                (string) $this->params['table'],
                [$idField => $userid],
                [$idField => $userid]
            );
            $user = $this->get($userid);
            if (!$this->is_active($user)) {
                throw new UserException('Account suspended', 403);
            }

            $existing = $this->get_credential($provider, $uid);
            if ($existing && (string) $existing['user_id'] !== (string) $userid) {
                throw new UserException('Credential already registered', 409);
            }

            $now = date('Y-m-d H:i:s');
            $payload = [
                'verified_at' => ($existing['verified_at'] ?? null) ?: $now,
                'token' => null,
                'token_expires_at' => null,
            ];
            if ($profileValue !== null) {
                $payload['profile'] = $profileValue;
            }
            if (!empty($this->params['credentials_last_login'])) {
                $payload[$this->params['credentials_last_login']] = $now;
            }

            if ($existing) {
                // Include the owner in the predicate. A concurrent reassignment
                // must never cause verification of someone else's identity.
                $updated = $db->update(
                    (string) $this->params['credentials_table'],
                    $payload,
                    ['user_id' => $userid, 'provider' => $provider, 'uid' => $uid]
                );
                if ($updated !== 1) {
                    // MySQL may report zero affected rows on an identical
                    // verified credential update. Confirm its current state.
                    $current = $this->get_credential($provider, $uid);
                    if (!$current
                        || (string) $current['user_id'] !== (string) $userid
                        || empty($current['verified_at'])
                        || !empty($current['token'])
                        || !empty($current['token_expires_at'])
                        || ($profileValue !== null
                            && $current['profile'] !== (
                                is_string($profileValue) ? (
                                    json_decode($profileValue, true) ?? $profileValue
                                ) : $profileValue
                            ))) {
                        throw new UserException('Credential changed while linking', 409);
                    }
                }
                return;
            }

            $payload['user_id'] = $userid;
            $payload['provider'] = $provider;
            $payload['uid'] = $uid;
            $payload['profile'] = $profileValue;
            if (!empty($this->params['credentials_created'])) {
                $payload[$this->params['credentials_created']] = $now;
            }
            // The unique (provider, uid) key prevents competing link requests
            // from attaching an identity to two different user accounts.
            $db->insert((string) $this->params['credentials_table'], $payload);
        });
    }

    /**
     * Tokens are per credential, never per user. Only trusted service code
     * should issue them and deliver them through the credential's verified
     * address/channel; never return this secret from a public HTTP endpoint.
     */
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
        $updated = $this->db->update($this->params['credentials_table'], [
            'token' => hash('sha256', $secret),
            'token_expires_at' => date('Y-m-d H:i:s', time() + max(60, (int) $this->params['credential_token_ttl'])),
        ], [
            'user_id' => $userid, 'provider' => $provider, 'uid' => $uid,
        ]);
        if ($updated !== 1) {
            throw new UserException('Credential not found', 404);
        }
        return $secret;
    }

    public function verify_credential_token(string $provider, string $uid, string $token): bool
    {
        if (!in_array($provider, (array) $this->params['credential_token_providers'], true)) {
            return false;
        }
        if ($token === '') {
            return false;
        }
        $credential = $this->get_credential($provider, $uid);
        if (!$credential || !empty($credential['verified_at'])) {
            return false;
        }
        $digest = $credential['token'] ?? null;
        $expires = $credential['token_expires_at'] ?? null;
        if (!is_string($digest) || !is_string($expires)
            || $expires <= date('Y-m-d H:i:s')
            || !hash_equals($digest, hash('sha256', $token))) {
            return false;
        }

        // Match the expiry snapshot as well as the token, so concurrent
        // rotation or expiry changes invalidate this attempt. Check the clock
        // again after the conditional UPDATE and roll back if it expired
        // between the initial read and the write.
        $expiredDuringRedemption = new \RuntimeException('Credential token expired during redemption');
        try {
            return $this->db->transaction(function (DB $db) use (
                $credential, $provider, $uid, $digest, $expires, $expiredDuringRedemption
            ): bool {
                $updated = $db->update($this->params['credentials_table'], [
                    'verified_at' => date('Y-m-d H:i:s'),
                    'token' => null,
                    'token_expires_at' => null,
                ], [
                    'user_id' => $credential['user_id'],
                    'provider' => $provider,
                    'uid' => $uid,
                    'token' => $digest,
                    'token_expires_at' => $expires,
                    'verified_at' => null,
                ]);
                if ($updated !== 1) {
                    return false;
                }
                if ($expires <= date('Y-m-d H:i:s')) {
                    throw $expiredDuringRedemption;
                }
                return true;
            });
        } catch (\RuntimeException $exception) {
            if ($exception === $expiredDuringRedemption) {
                return false;
            }
            throw $exception;
        }
    }

    public function mark_credential_verified($userid, string $provider, string $uid): void
    {
        $credential = $this->get_credential($provider, $uid);
        if (!$credential || ($credential['user_id'] ?? null) != $userid) {
            throw new UserException('Credential not found', 404);
        }
        $this->db->update($this->params['credentials_table'], [
            'verified_at' => $credential['verified_at'] ?: date('Y-m-d H:i:s'),
            'token' => null,
            'token_expires_at' => null,
        ], [
            'user_id' => $userid, 'provider' => $provider, 'uid' => $uid,
        ]);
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
        if (!empty($this->params['credentials_last_login'])) {
            $this->db->update($this->params['credentials_table'], [
                $this->params['credentials_last_login'] => null,
            ], [
                'user_id' => $userid,
                'provider' => $provider,
                'uid' => $uid,
            ]);
        }
        return $this->get_credential($provider, $uid);
    }

    public function rename_credential(
        $userid,
        string $provider,
        string $uid,
        string $newProvider,
        string $newUid
    ): array {
        return $this->db->transaction(function () use ($userid, $provider, $uid, $newProvider, $newUid): array {
            $this->lockCredentialOwner($userid);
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
            $this->db->update($this->params['credentials_table'], [
                'provider' => $newProvider,
                'uid' => $newUid,
                // Changing either identity component requires fresh proof.
                'verified_at' => ($provider === $newProvider && $uid === $newUid)
                    ? ($credential['verified_at'] ?? null) : null,
                'token' => null,
                'token_expires_at' => null,
            ], [
                'user_id' => $userid,
                'provider' => $provider,
                'uid' => $uid,
            ]);
            if ($provider !== $newProvider || $uid !== $newUid) {
                $this->revokeInvitationToken($userid);
            }

            return $this->get_credential($newProvider, $newUid);
        });
    }

    public function delete_credential($userid, string $provider, string $uid): bool
    {
        return $this->db->transaction(function (DB $db) use ($userid, $provider, $uid): bool {
            $this->lockCredentialOwner($userid);

            $credential = $this->get_credential($provider, $uid);
            if (!$credential || ($credential['user_id'] ?? null) != $userid) {
                throw new UserException('Credential not found', 404);
            }
            if ($db->count((string) $this->params['credentials_table'], ['user_id' => $userid]) <= 1) {
                throw new UserException('A user must have at least one credential', 409);
            }

            $deleted = $db->delete((string) $this->params['credentials_table'], [
                'user_id' => $userid,
                'provider' => $provider,
                'uid' => $uid,
            ]);
            if ($deleted !== 1) {
                throw new UserException('Credential not found', 404);
            }

            $this->revokeInvitationToken($userid);

            return true;
        });
    }

    private function lockCredentialOwner($userId): void
    {
        // Serialize identity changes with password setup on the owner row.
        $idField = (string) $this->params['id'];
        $this->db->update(
            (string) $this->params['table'],
            [$idField => $userId],
            [$idField => $userId]
        );
    }

    private function revokeInvitationToken($userId): void
    {
        $field = $this->params['token'];
        if (empty($field)) {
            return;
        }

        $idField = $this->params['id'];
        $user = $this->db->select($this->params['table'], [$idField => $userId])->fetch();
        $digest = (string) ($user[$field] ?? '');
        if (str_starts_with($digest, self::INVITATION_TOKEN_PREFIX)) {
            $payload = [$field => null];
            $expiresField = $this->params['token_expires_field'];
            if (is_string($expiresField) && $expiresField !== '') {
                $payload[$expiresField] = null;
            }
            $this->db->update($this->params['table'], $payload, [$idField => $userId, $field => $digest]);
        }
    }

    public function get_credentials($user_id, $key = 'id'): array
    {
        $user = $this->get($user_id, $key);
        $rows = $this->db->select(
            $this->params['credentials_table'],
            ['user_id' => $user[$this->params['id']]]
        )->all();

        $lastLoginField = $this->params['credentials_last_login'];
        $createdField = $this->params['credentials_created'];

        $result = [];
        foreach ($rows as $row) {
            $profile = $row['profile'] ?? null;
            if (is_string($profile) && $profile !== '') {
                $decoded = json_decode($profile, true);
                $profile = is_array($decoded) ? $decoded : $profile;
            }

            if (is_array($profile) && isset($profile['_auth']) && is_array($profile['_auth'])) {
                unset($profile['_auth']['token']);
            }

            $result[] = [
                'uid' => $row['uid'] ?? null,
                'provider' => $row['provider'] ?? null,
                'profile' => $profile,
                'verified_at' => $row['verified_at'] ?? null,
                'last_login' => ($lastLoginField && array_key_exists($lastLoginField, $row))
                    ? $row[$lastLoginField]
                    : ($row['last_login'] ?? null),
                'created' => ($createdField && array_key_exists($createdField, $row))
                    ? $row[$createdField]
                    : ($row['created'] ?? null),
            ];
        }

        usort($result, function (array $a, array $b): int {
            return [$a['provider'], $a['uid']] <=> [$b['provider'], $b['uid']];
        });

        return $result;
    }

    public function get_users_by_role($roleName): array
    {
        if (!$this->rolesEnabled()) {
            return [];
        }

        $rolesTable = (string) $this->params['roles_table'];
        $userRolesTable = (string) $this->params['user_roles_table'];
        $userRolesUserId = (string) $this->params['user_roles_user_id'];
        $userRolesRoleId = (string) $this->params['user_roles_role_id'];
        $roleIdField = (string) $this->params['role_id'];
        $roleNameField = (string) $this->params['role_name'];

        $role = $this->db->select(
            $rolesTable,
            [$roleNameField => $roleName],
            ['limit' => 1]
        )->fetch();
        if (!$role || !array_key_exists($roleIdField, $role)) {
            return [];
        }

        $memberships = $this->db->select(
            $userRolesTable,
            [$userRolesRoleId => $role[$roleIdField]],
            [
                'fields' => [$userRolesUserId],
                'order' => $userRolesUserId,
            ]
        )->all();

        $result = [];
        $seen = [];
        foreach ($memberships as $membership) {
            $userId = $membership[$userRolesUserId] ?? null;
            if ($userId === null) {
                continue;
            }

            $identity = (string) $userId;
            if (isset($seen[$identity])) {
                continue;
            }
            $seen[$identity] = true;

            try {
                $user = $this->userTable->get($userId);
            } catch (NotFoundException) {
                continue;
            }

            $user[$this->params['roles']] = $this->loadUserRoles($userId);
            $result[] = $this->sanitize_user($user);
        }

        return $result;
    }

    public function get_roles(): array
    {
        if (!$this->rolesEnabled()) {
            return [];
        }

        $rolesTable = (string) $this->params['roles_table'];
        $roleIdField = (string) $this->params['role_id'];
        $roleNameField = (string) $this->params['role_name'];

        $rows = $this->db->select($rolesTable, [], ['order' => $roleNameField])->all();
        return array_values(array_map(
            fn (array $row): string => (string) ($row[$roleNameField] ?? ''),
            $rows
        ));
    }

    private function hydrateUserRow(array $row): array
    {
        $row = $this->hydrateEagerRelations($row);

        $roleField = $this->params['roles'];
        $row[$roleField] = $this->loadUserRoles($row[$this->params['id']]);

        return $row;
    }

    private function rolesEnabled(): bool
    {
        return !empty($this->params['roles_table']) && !empty($this->params['user_roles_table']);
    }

    private function assertRoleConfig(): void
    {
        $rolesTable = $this->params['roles_table'];
        $userRolesTable = $this->params['user_roles_table'];
        if (($rolesTable && !$userRolesTable) || (!$rolesTable && $userRolesTable)) {
            throw new \InvalidArgumentException('Both roles_table and user_roles_table must be configured together');
        }
    }

    private function loadUserRoles(int|string $userId): array
    {
        if (!$this->rolesEnabled()) {
            return [];
        }

        $roleName = (string) $this->params['role_name'];
        $roleId = (string) $this->params['role_id'];
        $rolesTable = (string) $this->params['roles_table'];
        $userRolesTable = (string) $this->params['user_roles_table'];
        $userRolesUserId = (string) $this->params['user_roles_user_id'];
        $userRolesRoleId = (string) $this->params['user_roles_role_id'];

        $rows = $this->db->select(
            $userRolesTable,
            [$userRolesTable . '.' . $userRolesUserId => $userId],
            [
                'fields' => ['role_name' => 'r.' . $roleName],
                'join' => [
                    [
                        'type' => 'inner',
                        'table' => $rolesTable,
                        'alias' => 'r',
                        'on' => $userRolesTable . '.' . $userRolesRoleId . ' = r.' . $roleId,
                    ],
                ],
                'order' => 'r.' . $roleName,
            ]
        )->all();

        return array_values(array_map(
            fn (array $entry): string => (string) ($entry['role_name'] ?? ''),
            $rows
        ));
    }

    private function syncUserRoles(int|string $userId, array $roles): void
    {
        if (!$this->rolesEnabled()) {
            return;
        }

        $userRolesTable = (string) $this->params['user_roles_table'];
        $userRolesUserId = (string) $this->params['user_roles_user_id'];
        $userRolesRoleId = (string) $this->params['user_roles_role_id'];

        $this->db->delete($userRolesTable, [$userRolesUserId => $userId]);

        foreach ($this->resolveRoleIds($roles) as $roleId) {
            $this->db->insert($userRolesTable, [
                $userRolesUserId => $userId,
                $userRolesRoleId => $roleId,
            ]);
        }
    }

    private function resolveRoleIds(array $roles): array
    {
        if (!$this->rolesEnabled()) {
            return [];
        }

        $roleIds = [];
        $rolesTable = (string) $this->params['roles_table'];
        $roleIdField = (string) $this->params['role_id'];
        $roleNameField = (string) $this->params['role_name'];

        foreach ($roles as $roleName) {
            $existing = $this->db->select($rolesTable, [$roleNameField => $roleName], ['limit' => 1])->fetch();
            if ($existing && isset($existing[$roleIdField])) {
                $roleIds[] = $existing[$roleIdField];
                continue;
            }

            $inserted = $this->db->insert($rolesTable, [$roleNameField => $roleName]);
            if ($inserted !== null) {
                $roleIds[] = ctype_digit((string) $inserted) ? (int) $inserted : $inserted;
                continue;
            }
            throw new UserException("Unknown role `$roleName`", 400);
        }

        return array_values(array_unique($roleIds));
    }

    protected function userCanRelation(int $subjectId, string $resourceType, int $resourceId, string $ability): bool
    {
        $relation = $this->getRelationConfig($resourceType);
        if ($relation === null) {
            throw new \InvalidArgumentException("Unknown relation type `$resourceType`");
        }

        $rows = $this->db->select(
            $relation['table'],
            [
                $relation['subject_key'] => $subjectId,
                $relation['target_key'] => $resourceId,
            ]
        )->all();

        return $this->rowsAllowAbility($rows, $relation, $ability);
    }

    protected function userCanRelationList(int $subjectId, string $resourceType, string $ability): array
    {
        $relation = $this->getRelationConfig($resourceType);
        if ($relation === null) {
            throw new \InvalidArgumentException("Unknown relation type `$resourceType`");
        }

        $rows = $this->db->select(
            $relation['table'],
            [$relation['subject_key'] => $subjectId]
        )->all();

        $ids = [];
        foreach ($rows as $row) {
            if (!$this->rowAllowsAbility($row, $relation, $ability)) {
                continue;
            }

            $targetId = $row[$relation['target_key']] ?? null;
            if (is_int($targetId)) {
                $ids[] = $targetId;
                continue;
            }

            if (is_string($targetId) && ctype_digit($targetId)) {
                $ids[] = (int) $targetId;
            }
        }

        $ids = array_values(array_unique($ids));
        sort($ids);
        return $ids;
    }

    private function getRelationConfig(string $resourceType): ?array
    {
        $relations = $this->params['relations'];
        $relation = $relations[$resourceType] ?? null;
        if (!is_array($relation)) {
            return null;
        }

        $table = $relation['table'] ?? null;
        $subjectKey = $relation['subject_key'] ?? null;
        $targetKey = $relation['target_key'] ?? null;
        if (!is_string($table) || !is_string($subjectKey) || !is_string($targetKey)) {
            return null;
        }

        if (!isset($relation['ability_key']) && !isset($relation['role_key'])) {
            return null;
        }

        return $relation;
    }

    private function rowsAllowAbility(array $rows, array $relation, string $ability): bool
    {
        foreach ($rows as $row) {
            if ($this->rowAllowsAbility($row, $relation, $ability)) {
                return true;
            }
        }

        return false;
    }

    private function rowAllowsAbility(array $row, array $relation, string $ability): bool
    {
        $abilityKey = $relation['ability_key'] ?? null;
        if (is_string($abilityKey)) {
            return (($row[$abilityKey] ?? null) === $ability);
        }

        $roleKey = $relation['role_key'] ?? null;
        if (!is_string($roleKey)) {
            return false;
        }

        $role = (string) ($row[$roleKey] ?? '');
        if ($role === '') {
            return false;
        }

        $roleAbilities = $relation['role_abilities'] ?? [];
        if (!is_array($roleAbilities)) {
            return false;
        }

        $abilities = $roleAbilities[$role] ?? [];
        if (!is_array($abilities)) {
            return false;
        }

        return in_array($ability, $abilities, true);
    }

    private function hydrateEagerRelations(array $row): array
    {
        $relations = $this->params['relations'];
        if (!is_array($relations)) {
            return $row;
        }

        $subjectId = $row[$this->params['id']] ?? null;
        if (!is_int($subjectId)) {
            if (is_string($subjectId) && ctype_digit($subjectId)) {
                $subjectId = (int) $subjectId;
            } else {
                return $row;
            }
        }

        foreach ($relations as $relationName => $relation) {
            if (!is_array($relation) || !array_key_exists('eager', $relation)) {
                continue;
            }

            $eager = $relation['eager'];
            if ($eager === false || $eager === null) {
                continue;
            }

            if ($eager === true) {
                $eagerParams = [];
            } elseif (is_array($eager)) {
                $eagerParams = $eager;
            } else {
                throw new \InvalidArgumentException("Invalid eager config for relation `$relationName`");
            }

            $targetIds = $this->relationTargetIdsForSubject($relation, $subjectId);
            if ($targetIds === []) {
                $row[(string) $relationName] = [];
                continue;
            }

            $eagerTable = $relation['table'] ?? null;
            $subjectKey = $relation['subject_key'] ?? null;
            $eagerKey = $relation['target_key'] ?? null;
            if (!is_string($eagerTable) || !is_string($subjectKey) || !is_string($eagerKey)) {
                throw new \InvalidArgumentException("Invalid relation table/key config for relation `$relationName`");
            }

            $row[(string) $relationName] = $this->db->select(
                $eagerTable,
                [
                    $subjectKey => $subjectId,
                    $eagerKey => $targetIds,
                ],
                $eagerParams
            )->all();
        }

        return $row;
    }

    private function relationTargetIdsForSubject(array $relation, int $subjectId): array
    {
        $table = $relation['table'] ?? null;
        $subjectKey = $relation['subject_key'] ?? null;
        $targetKey = $relation['target_key'] ?? null;
        if (!is_string($table) || !is_string($subjectKey) || !is_string($targetKey)) {
            return [];
        }

        $rows = $this->db->select($table, [$subjectKey => $subjectId])->all();
        $ids = [];
        foreach ($rows as $entry) {
            $targetId = $entry[$targetKey] ?? null;
            if (is_int($targetId)) {
                $ids[] = $targetId;
            } elseif (is_string($targetId) && ctype_digit($targetId)) {
                $ids[] = (int) $targetId;
            }
        }

        $ids = array_values(array_unique($ids));
        sort($ids);
        return $ids;
    }

    private function findUserByResetToken(string $token): ?array
    {
        $tokenField = (string) $this->params['token'];
        $tokenExpiresField = $this->params['token_expires_field'];

        $rows = $this->userTable->select(
            [$tokenField => $this->resetTokenDigest($token)],
            ['range' => [0, 0]]
        );
        if (count($rows) === 0) {
            return null;
        }
        $row = $rows[0];

        if (is_string($tokenExpiresField) && $tokenExpiresField !== '') {
            $expiresAt = $row[$tokenExpiresField] ?? null;
            if (!is_string($expiresAt) || $expiresAt < date('Y-m-d H:i:s')) {
                return null;
            }
        }

        return $row;
    }

    private function resetTokenDigest(string $token): string
    {
        $digest = hash('sha256', $token);
        if (str_starts_with($token, self::INVITATION_TOKEN_PREFIX)) {
            return self::INVITATION_TOKEN_PREFIX . substr($digest, strlen(self::INVITATION_TOKEN_PREFIX));
        }

        return $digest;
    }

    private function intersectUserIds(?array $current, array $next): array
    {
        $normalize = static function (array $ids): array {
            $normalized = [];
            foreach ($ids as $id) {
                if ($id === null) {
                    continue;
                }
                $normalized[(string) $id] = $id;
            }
            return $normalized;
        };

        $nextMap = $normalize($next);
        if ($current === null) {
            return array_values($nextMap);
        }

        $currentMap = $normalize($current);
        return array_values(array_intersect_key($currentMap, $nextMap));
    }

    private function uuidV4(): string
    {
        $data = random_bytes(16);
        $data[6] = chr((ord($data[6]) & 0x0f) | 0x40);
        $data[8] = chr((ord($data[8]) & 0x3f) | 0x80);

        return vsprintf('%s%s-%s-%s-%s-%s%s%s', str_split(bin2hex($data), 4));
    }

}
