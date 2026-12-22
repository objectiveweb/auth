<?php

require_once dirname(__DIR__) . '/vendor/autoload.php';

use Objectiveweb\Auth\AuthException;
use Objectiveweb\Auth\DBAuth;
use Objectiveweb\Auth\Controller\AuthController;
use Objectiveweb\Auth\UserException;
use Objectiveweb\DB;
use PHPUnit\Framework\TestCase;

class DBAuthExpiryRaceDB extends DB
{
    public ?Closure $beforeVerificationUpdate = null;
    public ?Closure $beforeResetUpdate = null;

    public function update(string $table, array $data, ?array $where = null): int
    {
        if ($table === 'user' && array_key_exists('password', $data)
            && array_key_exists('token', $data) && $this->beforeResetUpdate !== null) {
            $callback = $this->beforeResetUpdate;
            $this->beforeResetUpdate = null;
            $callback();
        }
        if ($table === 'auth_credentials' && array_key_exists('verified_at', $data)
            && isset($where['token']) && $this->beforeVerificationUpdate !== null) {
            $callback = $this->beforeVerificationUpdate;
            $this->beforeVerificationUpdate = null;
            $callback();
        }
        return parent::update($table, $data, $where);
    }
}

/**
 * Fail AFTER a successful SQL write to verify the surrounding transaction
 * actually rolls it back (not just that the operation is skipped).
 */
class DBAuthAtomicLinkFailureDB extends DB
{
    public bool $failAfterCredentialInsert = false;
    public bool $failAfterCredentialUpdate = false;

    public function insert(string $table, array $data): ?string
    {
        $id = parent::insert($table, $data);
        if ($table === 'user_credentials' && !empty($data['verified_at'])
            && $this->failAfterCredentialInsert) {
            $this->failAfterCredentialInsert = false;
            throw new \RuntimeException('Simulated post-insert OAuth link failure');
        }
        return $id;
    }

    public function update(string $table, array $data, ?array $where = null): int
    {
        $updated = parent::update($table, $data, $where);
        if ($table === 'user_credentials' && array_key_exists('verified_at', $data)
            && $updated === 1 && $this->failAfterCredentialUpdate) {
            $this->failAfterCredentialUpdate = false;
            throw new \RuntimeException('Simulated post-update OAuth link failure');
        }
        return $updated;
    }
}

class DBAuthSqliteTest extends TestCase
{
    private static DB $db;
    private static DBAuth $auth;

    public static function setUpBeforeClass(): void
    {
        self::$db = new DB('sqlite::memory:');

        self::$db->query(
            'CREATE TABLE auth_user (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                uuid TEXT NOT NULL UNIQUE,
                name TEXT,
                image TEXT,
                created TEXT,
                password TEXT,
                token TEXT,
                token_expires_at TEXT,
                disabled_at TEXT
            )'
        )->exec();

        self::$db->query('CREATE INDEX auth_user_token_idx ON auth_user(token)')->exec();

        self::$db->query(
            'CREATE TABLE auth_credentials (
                uid TEXT NOT NULL,
                provider TEXT NOT NULL,
                user_id INTEGER NOT NULL,
                profile TEXT NULL,
                token TEXT NULL,
                token_expires_at TEXT NULL,
                verified_at TEXT NULL,
                last_login TEXT NULL,
                created TEXT NULL,
                PRIMARY KEY(uid, provider)
            )'
        )->exec();

        self::$db->query(
            'CREATE TABLE auth_role (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL UNIQUE
            )'
        )->exec();

        self::$db->query(
            'CREATE TABLE auth_user_role (
                user_id INTEGER NOT NULL,
                role_id INTEGER NOT NULL,
                PRIMARY KEY(user_id, role_id)
            )'
        )->exec();

        self::$db->query(
            'CREATE TABLE user_delegations (
                user_id INTEGER NOT NULL,
                target_user_id INTEGER NOT NULL,
                ability TEXT NOT NULL
            )'
        )->exec();

        self::$db->query(
            'CREATE TABLE item_users (
                user_id INTEGER NOT NULL,
                item_id INTEGER NOT NULL,
                ability TEXT NOT NULL
            )'
        )->exec();

        self::$db->query(
            'CREATE TABLE managed_items (
                user_id INTEGER NOT NULL,
                item_id INTEGER NOT NULL,
                PRIMARY KEY(user_id, item_id)
            )'
        )->exec();

        self::$auth = new DBAuth(self::$db, [
            'table' => 'auth_user',
            'credentials_table' => 'auth_credentials',
            'created' => 'created',
            'token' => 'token',
            'credentials_last_login' => 'last_login',
            'credentials_created' => 'created',
            'roles' => 'roles',
            'disabled_at' => 'disabled_at',
            'roles_table' => 'auth_role',
            'user_roles_table' => 'auth_user_role',
            'relations' => [
                'user' => [
                    'table' => 'user_delegations',
                    'subject_key' => 'user_id',
                    'target_key' => 'target_user_id',
                    'ability_key' => 'ability',
                    'target_is_user' => true,
                    'auth_owned' => true,
                ],
                'item' => [
                    'table' => 'item_users',
                    'subject_key' => 'user_id',
                    'target_key' => 'item_id',
                    'ability_key' => 'ability',
                ],
            ],
        ]);
    }

    protected function setUp(): void
    {
        $_SESSION = [];
        self::$db->query('DELETE FROM auth_credentials')->exec();
        self::$db->query('DELETE FROM auth_user_role')->exec();
        self::$db->query('DELETE FROM auth_role')->exec();
        self::$db->query('DELETE FROM user_delegations')->exec();
        self::$db->query('DELETE FROM item_users')->exec();
        self::$db->query('DELETE FROM managed_items')->exec();
        self::$db->query('DELETE FROM auth_user')->exec();
    }


    public function testRegistration(): void
    {
        $user = self::$auth->register('alice@example.com', 'secret', ['name' => 'Alice']);
        $this->assertArrayHasKey('id', $user);
        $this->assertSame(1, (int) $user['id']);
        $this->assertArrayHasKey('uuid', $user);
        $this->assertMatchesRegularExpression(
            '/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/',
            $user['uuid']
        );
        $this->assertSame('Alice', $user['name']);
        $this->assertArrayNotHasKey('password', $user);
        $this->assertArrayNotHasKey('token', $user);
        $this->assertArrayNotHasKey('token_expires_at', $user);

        $stored = self::$auth->get($user['id']);
        $this->assertArrayHasKey('password', $stored);

        $logged = self::$auth->login('alice@example.com', 'secret');
        $this->assertSame($user['id'], $logged['id']);
        $this->assertMatchesRegularExpression(
            '/[0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2}/',
            $logged['created']
        );
        $this->assertTrue(self::$auth->check());

        $sessionUser = self::$auth->user();
        $this->assertSame($user['id'], $sessionUser['id']);

        self::$auth->logout();
        $this->assertFalse(self::$auth->check());
    }

    public function testInvalidLogin(): void
    {
        $this->expectException(AuthException::class);
        $this->expectExceptionCode(401);
        self::$auth->login('nouser@example.com', 'pass');
    }

    public function testInvalidPassword(): void
    {
        self::$auth->register('alice@example.com', 'secret');
        $this->expectException(AuthException::class);
        self::$auth->login('alice@example.com', 'wrong');
    }

    public function testLoginWithPhoneProviderWhenConfiguredInLoginProviders(): void
    {
        $auth = new DBAuth(self::$db, [
            'table' => 'auth_user',
            'credentials_table' => 'auth_credentials',
            'token' => 'token',
            'created' => 'created',
            'roles_table' => 'auth_role',
            'user_roles_table' => 'auth_user_role',
            'login_providers' => ['phone', 'email', 'local'],
        ]);

        $auth->register('+5511999999999', 'secret', ['provider' => 'phone', 'name' => 'Phone User']);
        $logged = $auth->login('+5511999999999', 'secret');

        $this->assertSame('Phone User', $logged['name']);
    }

    public function testUsesCredentialLastLoginDefaultWithConfiguredRoleTables(): void
    {
        $auth = new DBAuth(self::$db, [
            'table' => 'auth_user',
            'credentials_table' => 'auth_credentials',
            'token' => 'token',
            'created' => 'created',
            'roles_table' => 'auth_role',
            'user_roles_table' => 'auth_user_role',
        ]);

        $user = $auth->register('autodetect@example.com', 'secret', [
            'roles' => ['admin'],
        ]);

        self::$db->update('auth_credentials', ['last_login' => null], [
            'provider' => 'local',
            'uid' => 'autodetect@example.com',
        ]);

        $logged = $auth->login('autodetect@example.com', 'secret');
        $credential = $auth->get_credential('local', 'autodetect@example.com');

        $this->assertSame($user['id'], $logged['id']);
        $this->assertSame(['admin'], $logged['roles']);
        $this->assertNotNull($credential['last_login'] ?? null);
    }

    public function testLoginHydratesRolesWhenRoleIsAssignedInDatabase(): void
    {
        $user = self::$auth->register('dbrole@example.com', 'secret', ['name' => 'DB Role User']);

        $roleId = self::$db->insert('auth_role', ['name' => 'manager']);
        self::$db->insert('auth_user_role', [
            'user_id' => $user['id'],
            'role_id' => $roleId,
        ]);

        $logged = self::$auth->login('dbrole@example.com', 'secret');
        $this->assertArrayHasKey('roles', $logged);
        $this->assertSame(['manager'], $logged['roles']);

        $sessionUser = self::$auth->user();
        $this->assertArrayHasKey('roles', $sessionUser);
        $this->assertSame(['manager'], $sessionUser['roles']);
    }

    public function testLoginHydratesRolesWhenRoleTablesAreConfiguredAtInstantiation(): void
    {
        $auth = new DBAuth(self::$db, [
            'table' => 'auth_user',
            'credentials_table' => 'auth_credentials',
            'token' => 'token',
            'created' => 'created',
            'roles_table' => 'auth_role',
            'user_roles_table' => 'auth_user_role',
        ]);

        $user = $auth->register('autorole@example.com', 'secret');
        $roleId = self::$db->insert('auth_role', ['name' => 'viewer']);
        self::$db->insert('auth_user_role', [
            'user_id' => $user['id'],
            'role_id' => $roleId,
        ]);

        $logged = $auth->login('autorole@example.com', 'secret');
        $this->assertArrayHasKey('roles', $logged);
        $this->assertSame(['viewer'], $logged['roles']);
    }

    public function testPasswd(): void
    {
        $user = self::$auth->register('alice@example.com', 'secret');
        $account = self::$auth->get_credential('local', 'alice@example.com');

        $this->assertNotFalse($account);

        $updated = self::$auth->passwd($account['user_id'], 'new-secret');
        $this->assertTrue($updated);

        $logged = self::$auth->login('alice@example.com', 'new-secret');
        $this->assertSame($user['id'], $logged['id']);
    }

    public function testPasswdInvalidatesOutstandingResetToken(): void
    {
        $user = self::$auth->register('revoke-reset@example.com', 'original-secret');
        $token = self::$auth->update_token($user['id']);
        $before = self::$auth->get($user['id']);
        $this->assertSame(hash('sha256', $token), $before['token']);
        $this->assertNotNull($before['token_expires_at']);

        $this->assertTrue(self::$auth->passwd($user['id'], 'changed-secret'));
        $after = self::$auth->get($user['id']);
        $this->assertTrue(password_verify('changed-secret', $after['password']));
        $this->assertNull($after['token']);
        $this->assertNull($after['token_expires_at']);

        try {
            self::$auth->passwd_reset($token, 'should-not-work');
            $this->fail('A reset link issued before password change was accepted');
        } catch (UserException $exception) {
            $this->assertSame(404, $exception->getCode());
        }

        $this->assertSame($user['id'], self::$auth->login('revoke-reset@example.com', 'changed-secret')['id']);
        $this->assertTrue(password_verify('changed-secret', self::$auth->get($user['id'])['password']));
    }

    public function testUpdate(): void
    {
        $user = self::$auth->register('alice@example.com', 'secret', ['name' => 'Alice']);
        $account = self::$auth->get_credential('local', 'alice@example.com');

        $current = self::$auth->get($account['user_id']);
        $this->assertSame('Alice', $current['name']);
        $this->assertSame($user['uuid'], $current['uuid']);

        self::$auth->update($user['id'], ['name' => 'Alice Updated', 'uuid' => 'manual-value']);
        $updated = self::$auth->get($user['id']);

        $this->assertSame('Alice Updated', $updated['name']);
        $this->assertSame($user['uuid'], $updated['uuid']);
    }

    public function testQuery(): void
    {
        self::$auth->register('alice@example.com', 'secret', ['name' => 'Alice']);
        $list = self::$auth->query();

        $this->assertInstanceOf(\Objectiveweb\DB\Collection::class, $list);
        $this->assertCount(1, $list);
        $this->assertSame(1, $list->total());
        $this->assertSame('items 0-0/1', $list->contentRange());
        $this->assertSame('Alice', $list[0]['name']);
        $this->assertArrayNotHasKey('password', $list[0]);
        $this->assertArrayNotHasKey('token', $list[0]);
        $this->assertArrayNotHasKey('token_expires_at', $list[0]);
    }

    public function testQueryPaginatesAndSortsBeforeHydration(): void
    {
        self::$auth->register('charlie@example.com', 'secret', ['name' => 'Charlie']);
        self::$auth->register('alice@example.com', 'secret', ['name' => 'Alice']);
        self::$auth->register('bob@example.com', 'secret', ['name' => 'Bob']);

        $first = self::$auth->query([
            'page' => 0,
            'size' => 2,
            'sort' => 'name ASC',
        ]);
        $second = self::$auth->query([
            'page' => 1,
            'size' => 2,
            'sort' => 'name ASC',
        ]);

        $this->assertSame(3, $first->total());
        $this->assertSame('items 0-1/3', $first->contentRange());
        $this->assertSame('items 2-2/3', $second->contentRange());
        $this->assertSame(['Alice', 'Bob'], array_column($first->data(), 'name'));
        $this->assertSame(['Charlie'], array_column($second->data(), 'name'));

        foreach ($first as $user) {
            $this->assertArrayHasKey('credentials', $user);
            $this->assertCount(1, $user['credentials']);
        }
    }

    public function testQueryCombinesSearchRoleAndLifecycleFilters(): void
    {
        self::$auth->register('active-admin@example.com', 'secret', [
            'name' => 'Active Admin',
            'roles' => ['admin'],
        ]);
        self::$auth->register('suspended-admin@example.com', 'secret', [
            'name' => 'Suspended Admin',
            'roles' => ['admin'],
            'disabled_at' => '2026-09-30 12:00:00',
        ]);
        self::$auth->register('active-viewer@example.com', 'secret', [
            'name' => 'Active Viewer',
            'roles' => ['viewer'],
        ]);

        $result = self::$auth->query([
            'q' => 'admin@example.com',
            'role' => 'admin',
            'status' => 'active',
            'size' => 10,
        ]);

        $this->assertSame(1, $result->total());
        $this->assertSame('Active Admin', $result[0]['name']);
        $this->assertSame(['admin'], $result[0]['roles']);
        $this->assertSame(
            'active-admin@example.com',
            $result[0]['credentials'][0]['uid']
        );
    }

    public function testQueryUnassignedWorksWithAndWithoutRoleTables(): void
    {
        self::$auth->register('assigned@example.com', 'secret', ['roles' => ['admin']]);
        self::$auth->register('unassigned@example.com', 'secret');

        $withRoles = self::$auth->query(['role' => 'unassigned', 'size' => 10]);
        $this->assertSame(1, $withRoles->total());
        $this->assertSame('unassigned', $withRoles[0]['name']);

        $withoutRoles = new DBAuth(self::$db, [
            'table' => 'auth_user',
            'credentials_table' => 'auth_credentials',
            'created' => 'created',
            'token' => 'token',
            'credentials_last_login' => 'last_login',
            'credentials_created' => 'created',
            'roles_table' => null,
            'user_roles_table' => null,
        ]);
        $result = $withoutRoles->query(['role' => 'unassigned', 'size' => 10]);
        $this->assertSame(2, $result->total());
    }

    public function testRequestToken(): void
    {
        $user = self::$auth->register('alice@example.com', 'secret');
        $account = self::$auth->get_credential('local', 'alice@example.com');
        $this->assertSame($user['id'], $account['user_id']);

        $token = self::$auth->update_token($account['user_id']);
        $stored = self::$db->select('auth_user', ['id' => $account['user_id']], ['limit' => 1])->fetch();
        $this->assertIsString($stored['token']);
        $this->assertSame(hash('sha256', $token), $stored['token']);
        $this->assertSame(64, strlen($stored['token']));
        $this->assertNotNull($stored['token_expires_at']);
        $reset = self::$auth->passwd_reset($token, 'final-secret');
        $this->assertArrayNotHasKey('password', $reset);
        $this->assertArrayNotHasKey('token', $reset);
        $this->assertArrayNotHasKey('token_expires_at', $reset);

        $logged = self::$auth->login('alice@example.com', 'final-secret');
        $this->assertSame($user['id'], $logged['id']);
    }

    public function testPasswdResetTokenCannotBeReused(): void
    {
        $user = self::$auth->register('single-use@example.com', 'original-secret');
        $token = self::$auth->update_token($user['id']);

        self::$auth->passwd_reset($token, 'first-password');

        try {
            self::$auth->passwd_reset($token, 'second-password');
            $this->fail('A consumed password reset token was accepted again');
        } catch (UserException $exception) {
            $this->assertSame(404, $exception->getCode());
        }

        $row = self::$db->select('auth_user', ['id' => $user['id']], ['limit' => 1])->fetch();
        $this->assertTrue(password_verify('first-password', $row['password']));
        $this->assertFalse(password_verify('second-password', $row['password']));
        $this->assertNull($row['token']);
        $this->assertNull($row['token_expires_at']);
    }

    /**
     * A different database connection redeems the token after this request
     * has read it but before its conditional UPDATE. The stale request must
     * not overwrite the winning password or undo its committed token removal.
     */
    public function testPasswdResetConcurrentRequestsCannotOverwriteWinner(): void
    {
        $file = tempnam(sys_get_temp_dir(), 'auth-reset-');
        $this->assertIsString($file);

        try {
            [$db, $auth, $userId, $token] = $this->passwordResetRaceFixture('sqlite:' . $file);
            $competitorDb = new DB('sqlite:' . $file);
            $competitorSucceeded = false;

            $db->beforeResetUpdate = static function () use (
                $competitorDb, $userId, $token, &$competitorSucceeded
            ): void {
                $competitorSucceeded = $competitorDb->update('user', [
                    'password' => password_hash('winning-password', PASSWORD_BCRYPT),
                    'token' => null,
                    'token_expires_at' => null,
                ], [
                    'id' => $userId,
                    'token' => hash('sha256', $token),
                ]) === 1;
            };

            try {
                $auth->passwd_reset($token, 'stale-password');
                $this->fail('The losing concurrent reset overwrote the winner');
            } catch (UserException $exception) {
                $this->assertSame(404, $exception->getCode());
            }

            $this->assertTrue($competitorSucceeded);
            $row = $db->select('user', ['id' => $userId], ['limit' => 1])->fetch();
            $this->assertTrue(password_verify('winning-password', $row['password']));
            $this->assertFalse(password_verify('stale-password', $row['password']));
            $this->assertNull($row['token']);
        } finally {
            unlink($file);
        }
    }

    public function testPasswdResetDoesNotOverwriteRotatedToken(): void
    {
        $file = tempnam(sys_get_temp_dir(), 'auth-reset-');
        $this->assertIsString($file);

        try {
            [$db, $auth, $userId, $oldToken] = $this->passwordResetRaceFixture('sqlite:' . $file);
            $competingAuth = new DBAuth(new DB('sqlite:' . $file), [
                'table' => 'user',
                'created' => null,
                'uuid' => null,
                'token' => 'token',
                'roles_table' => null,
                'user_roles_table' => null,
            ]);
            $newToken = null;
            $db->beforeResetUpdate = static function () use (
                $competingAuth, $userId, &$newToken
            ): void {
                $newToken = $competingAuth->update_token($userId);
            };

            try {
                $auth->passwd_reset($oldToken, 'should-not-be-set');
                $this->fail('A rotated token was ignored by the conditional update');
            } catch (UserException $exception) {
                $this->assertSame(404, $exception->getCode());
            }

            $row = $db->select('user', ['id' => $userId], ['limit' => 1])->fetch();
            $this->assertTrue(password_verify('original-secret', $row['password']));
            $this->assertSame(hash('sha256', $newToken), $row['token']);
            $auth->passwd_reset($newToken, 'new-secret');
            $row = $db->select('user', ['id' => $userId], ['limit' => 1])->fetch();
            $this->assertTrue(password_verify('new-secret', $row['password']));
        } finally {
            unlink($file);
        }
    }

    /**
     * A row-lock wait can outlive token expiry even if the stored token and
     * expiration remain unchanged. The successful UPDATE must roll back.
     */
    public function testPasswdResetRollsBackIfTokenExpiresDuringUpdate(): void
    {
        [$db, $auth, $userId, $token] = $this->passwordResetRaceFixture();
        $deadline = date('Y-m-d H:i:s', time() + 1);
        $db->update('user', ['token_expires_at' => $deadline], ['id' => $userId]);
        $original = $db->select('user', ['id' => $userId], ['limit' => 1])->fetch();

        $db->beforeResetUpdate = static function () use ($deadline): void {
            while (date('Y-m-d H:i:s') <= $deadline) {
                usleep(100000);
            }
        };

        try {
            $auth->passwd_reset($token, 'should-not-be-set');
            $this->fail('Reset was accepted after expiring during the write');
        } catch (UserException $exception) {
            $this->assertSame(404, $exception->getCode());
        }

        $row = $db->select('user', ['id' => $userId], ['limit' => 1])->fetch();
        $this->assertSame($original['password'], $row['password']);
        $this->assertTrue(password_verify('original-secret', $row['password']));
        $this->assertSame(hash('sha256', $token), $row['token']);
        $this->assertSame($deadline, $row['token_expires_at']);
    }

    /** @return array{DBAuthExpiryRaceDB, DBAuth, int|string, string} */
    private function passwordResetRaceFixture(string $dsn = 'sqlite::memory:'): array
    {
        $db = new DBAuthExpiryRaceDB($dsn);
        $db->query(
            'CREATE TABLE user (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                password TEXT,
                token TEXT,
                token_expires_at TEXT
            )'
        )->exec();
        $auth = new DBAuth($db, [
            'table' => 'user',
            'created' => null,
            'uuid' => null,
            'token' => 'token',
            'roles_table' => null,
            'user_roles_table' => null,
        ]);
        $userId = $db->insert('user', [
            'password' => password_hash('original-secret', PASSWORD_BCRYPT),
            'token' => null,
            'token_expires_at' => null,
        ]);
        return [$db, $auth, $userId, $auth->update_token($userId)];
    }

    public function testPasswdResetRejectsExpiredToken(): void
    {
        $user = self::$auth->register('expired@example.com', 'secret');
        $token = self::$auth->update_token($user['id']);
        self::$db->update('auth_user', ['token_expires_at' => '2000-01-01 00:00:00'], ['id' => $user['id']]);

        $this->expectException(UserException::class);
        self::$auth->passwd_reset($token, 'new-secret');
    }

    public function testGetByConfiguredUuidUsesUserTable(): void
    {
        $user = self::$auth->register('uuid-lookup@example.com', 'secret');

        $loaded = self::$auth->get($user['uuid'], 'uuid');

        $this->assertSame((int) $user['id'], (int) $loaded['id']);
        $this->assertSame($user['uuid'], $loaded['uuid']);
    }

    public function testPasswdResetUsesConfiguredDatabasePrefix(): void
    {
        $db = new DB('sqlite::memory:', null, '', ['prefix' => 'app_']);
        $db->query(
            'CREATE TABLE app_user (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                password TEXT,
                token TEXT,
                token_expires_at TEXT
            )'
        )->exec();

        $auth = new DBAuth($db, [
            'table' => 'user',
            'created' => null,
            'uuid' => null,
            'token' => 'token',
            'roles_table' => null,
            'user_roles_table' => null,
        ]);

        $userId = $db->insert('user', ['password' => null, 'token' => null, 'token_expires_at' => null]);
        $token = $auth->update_token($userId);
        $user = $auth->passwd_reset($token, 'new-secret');

        $this->assertSame((int) $userId, (int) $user['id']);
        $stored = $db->select('user', ['id' => $userId], ['limit' => 1])->fetch();
        $this->assertTrue(password_verify('new-secret', $stored['password']));
        $this->assertNull($stored['token']);
        $this->assertNull($stored['token_expires_at']);
    }

    public function testDbAuthAuthenticatedPasswordChangeVerifiesCurrentPassword(): void
    {
        $user = self::$auth->register('db-password-change@example.com', 'old-secret');
        $outstandingReset = self::$auth->update_token($user['id']);
        self::$auth->login('db-password-change@example.com', 'old-secret');
        $controller = new AuthController(self::$auth);

        $originalHeader = $_SERVER['HTTP_X_CSRF_TOKEN'] ?? null;
        $_SERVER['HTTP_X_CSRF_TOKEN'] = $controller->index()['_csrf'];

        try {
            try {
                $controller->postPassword([
                    'current_password' => 'invalid',
                    'password' => 'new-secret',
                    'confirm' => 'new-secret',
                ]);
                $this->fail('Incorrect current password was accepted');
            } catch (AuthException $exception) {
                $this->assertSame(401, $exception->getCode());
            }

            $this->assertTrue(password_verify('old-secret', self::$auth->get($user['id'])['password']));
            $this->assertTrue($controller->postPassword([
                'current_password' => 'old-secret',
                'password' => 'new-secret',
                'confirm' => 'new-secret',
            ]));
            $updated = self::$auth->get($user['id']);
            $this->assertTrue(password_verify('new-secret', $updated['password']));
            $this->assertNull($updated['token']);
            $this->assertNull($updated['token_expires_at']);
            try {
                self::$auth->passwd_reset($outstandingReset, 'stale-reset-secret');
                $this->fail('Authenticated password change left a reset token active');
            } catch (UserException $exception) {
                $this->assertSame(404, $exception->getCode());
            }

            self::$auth->logout();
            $this->assertSame($user['id'], self::$auth->login('db-password-change@example.com', 'new-secret')['id']);
        } finally {
            if ($originalHeader === null) {
                unset($_SERVER['HTTP_X_CSRF_TOKEN']);
            } else {
                $_SERVER['HTTP_X_CSRF_TOKEN'] = $originalHeader;
            }
        }
    }

    public function testAnonymousRecoveryUsesOnlyVerifiedDbAuthCredentials(): void
    {
        $user = self::$auth->register('db-recovery@example.com', 'secret');
        $controller = new AuthController(self::$auth);
        $deliveries = [];
        $previousCallback = self::$auth->params['token_callback'];
        self::$auth->params['token_callback'] = static function (array $credential) use (&$deliveries): void {
            $deliveries[] = $credential;
        };

        try {
            $existingToken = self::$auth->update_token($user['id']);
            $existingDigest = self::$auth->get($user['id'])['token'];

            $this->assertSame([], $controller->postPassword(['uid' => 'db-recovery@example.com']));
            $this->assertSame([], $controller->postPassword(['uid' => 'unknown@example.com']));
            $this->assertSame([], $deliveries);
            $this->assertSame($existingDigest, self::$auth->get($user['id'])['token']);

            $proof = self::$auth->issue_credential_token($user['id'], 'local', 'db-recovery@example.com');
            $this->assertTrue(self::$auth->verify_credential_token('local', 'db-recovery@example.com', $proof));

            $this->assertSame([], $controller->postPassword(['uid' => 'db-recovery@example.com']));
            $this->assertCount(1, $deliveries);
            $this->assertSame('local', $deliveries[0]['provider']);
            $this->assertNotSame($existingToken, $deliveries[0]['token']);
            $this->assertSame(
                hash('sha256', $deliveries[0]['token']),
                self::$auth->get($user['id'])['token']
            );
        } finally {
            self::$auth->params['token_callback'] = $previousCallback;
        }
    }

    public function testAuthControllerResponsesDoNotExposeUserSecrets(): void
    {
        $controller = new AuthController(self::$auth);

        $registered = $controller->postRegister([
            'uid' => 'controller@example.com',
            'password' => 'secret',
        ]);
        $this->assertArrayNotHasKey('password', $registered);
        $this->assertArrayNotHasKey('token', $registered);
        $this->assertArrayNotHasKey('token_expires_at', $registered);

        $token = self::$auth->update_token($registered['id']);
        $reset = $controller->postToken([
            'token' => $token,
            'password' => 'new-secret',
            'confirm' => 'new-secret',
        ]);
        $this->assertArrayNotHasKey('password', $reset);
        $this->assertArrayNotHasKey('token', $reset);
        $this->assertArrayNotHasKey('token_expires_at', $reset);
    }

    public function testPublicPasswordlessRegistrationRollbackOnDeliveryException(): void
    {
        $previous = self::$auth->params['invitation_callback'];
        self::$auth->params['invitation_callback'] = static function (): void {
            throw new \RuntimeException('email service unavailable');
        };
        try {
            $beforeUsers = self::$db->count('auth_user', []);
            $beforeCredentials = self::$db->count('auth_credentials', []);
            try {
                (new AuthController(self::$auth))->postRegister([
                    'uid' => 'db-public-invite@example.com',
                ]);
                $this->fail('Expected failure from invitation delivery');
            } catch (\RuntimeException $exception) {
                $this->assertSame('email service unavailable', $exception->getMessage());
            }

            $this->assertSame($beforeUsers, self::$db->count('auth_user', []));
            $this->assertSame($beforeCredentials, self::$db->count('auth_credentials', []));
            $this->assertFalse(self::$auth->get_credential('local', 'db-public-invite@example.com'));
        } finally {
            self::$auth->params['invitation_callback'] = $previous;
        }
    }

    public function testInvitationVerifiesOnlyTheDeliveredCredentialAndEnablesRecovery(): void
    {
        $auth = self::$auth;
        $controller = new AuthController($auth);
        $address = 'db-invitation-recipient@example.com';
        $otherAddress = 'db-invitation-other@example.com';
        $invitation = null;
        $recoveries = [];
        $previousInvitation = $auth->params['invitation_callback'];
        $previousRecovery = $auth->params['token_callback'];
        $auth->params['invitation_callback'] = static function (
            array $user, array $credentials, string $token
        ) use (&$invitation): void {
            $invitation = compact('credentials', 'token');
        };
        $auth->params['token_callback'] = static function (array $credential) use (&$recoveries): void {
            $recoveries[] = $credential;
        };

        try {
            $user = $auth->register($address);
            $auth->create_credential($user['id'], 'local', $otherAddress);
            $auth->create_credential($user['id'], 'oauth', $otherAddress);
            // In the sorted local credentials, "other" precedes "recipient".
            $proof = $auth->issue_credential_token($user['id'], 'local', $otherAddress);
            $auth->invite($user['id']);

            $this->assertSame([$otherAddress], array_column($invitation['credentials'], 'uid'));
            $this->assertNull($auth->get_credential('local', $otherAddress)['verified_at']);
            $this->assertFalse($auth->verify_credential_token('local', $otherAddress, $invitation['token']));
            $this->assertSame(hash('sha256', $proof), $auth->get_credential('local', $otherAddress)['token']);
            $controller->postPassword(['uid' => $otherAddress]);
            $this->assertSame([], $recoveries);

            $this->assertSame($user['id'], $controller->postToken([
                'token' => $invitation['token'],
                'password' => 'set-secret',
                'confirm' => 'set-secret',
            ])['id']);

            $this->assertNotNull($auth->get_credential('local', $otherAddress)['verified_at']);
            $this->assertNull($auth->get_credential('local', $address)['verified_at']);
            $this->assertNull($auth->get_credential('oauth', $otherAddress)['verified_at']);
            $controller->postPassword(['uid' => $otherAddress]);
            $controller->postPassword(['uid' => $address]);
            $this->assertSame([$otherAddress], array_column($recoveries, 'uid'));

            $this->expectException(UserException::class);
            $this->expectExceptionCode(404);
            $auth->passwd_reset($invitation['token'], 'replay-secret');
        } finally {
            $auth->params['invitation_callback'] = $previousInvitation;
            $auth->params['token_callback'] = $previousRecovery;
        }
    }

    public function testChangingInvitationRecipientRevokesSetupWithoutChangingPassword(): void
    {
        $auth = self::$auth;
        $address = 'db-invite-rename@example.com';
        $renamed = 'db-invite-renamed@example.com';
        $token = null;
        $previous = $auth->params['invitation_callback'];
        $auth->params['invitation_callback'] = static function (
            array $user, array $credentials, string $delivered
        ) use (&$token): void {
            $token = $delivered;
        };

        try {
            $user = $auth->register($address, null, [], true);
            $auth->rename_credential($user['id'], 'local', $address, 'local', $renamed);
            $auth->rename_credential($user['id'], 'local', $renamed, 'local', $address);
            try {
                $auth->passwd_reset($token, 'set-secret');
                $this->fail('The original setup token was accepted after renaming its recipient');
            } catch (UserException $exception) {
                $this->assertSame(404, $exception->getCode());
            }

            $this->assertNull($auth->get($user['id'])['password']);
            $this->assertNull($auth->get_credential('local', $address)['verified_at']);
            $reset = $auth->update_token($user['id']);
            $auth->passwd_reset($reset, 'reset-secret');
            $this->assertNull($auth->get_credential('local', $address)['verified_at']);
        } finally {
            $auth->params['invitation_callback'] = $previous;
        }
    }

    public function testInvitationCallbackReceivesSanitizedUser(): void
    {
        $captured = null;
        self::$auth->params['invitation_callback'] = function (array $user) use (&$captured): void {
            $captured = $user;
        };

        try {
            $user = self::$auth->register('invite@example.com', 'secret');
            self::$auth->invite($user['id']);

            $this->assertIsArray($captured);
            $this->assertArrayNotHasKey('password', $captured);
            $this->assertArrayNotHasKey('token', $captured);
            $this->assertArrayNotHasKey('token_expires_at', $captured);
        } finally {
            self::$auth->params['invitation_callback'] = null;
        }
    }

    public function testDuplicateCredentialExceptionDoesNotExposeUserSecrets(): void
    {
        self::$auth->register('duplicate@example.com', 'secret');

        try {
            self::$auth->register('duplicate@example.com', 'another-secret');
            $this->fail('Expected duplicate credential exception');
        } catch (UserException $exception) {
            $user = $exception->getUser();
            $this->assertIsArray($user);
            $this->assertArrayNotHasKey('password', $user);
            $this->assertArrayNotHasKey('token', $user);
            $this->assertArrayNotHasKey('token_expires_at', $user);
        }
    }

    public function testDelete(): void
    {
        $this->expectException(AuthException::class);
        $this->expectExceptionCode(401);

        self::$auth->register('alice@example.com', 'secret');
        $account = self::$auth->get_credential('local', 'alice@example.com');
        self::$auth->logout();

        self::$auth->delete($account['user_id']);
        self::$auth->login('alice@example.com', 'secret');
    }

    public function testGetCredentialsReturnsOnlyExpectedFields(): void
    {
        $user = self::$auth->register('alice@example.com', 'secret');
        self::$auth->update_credential($user['id'], 'phone', '+5511999999999', ['carrier' => 'test']);

        $credentials = self::$auth->get_credentials($user['id']);

        $this->assertCount(2, $credentials);
        foreach ($credentials as $credential) {
            $this->assertSame(
                ['uid', 'provider', 'profile', 'verified_at', 'last_login', 'created'],
                array_keys($credential)
            );
            $this->assertArrayHasKey('last_login', $credential);
            $this->assertNotNull($credential['created']);
        }
    }

    public function testUserCanChecksRoles(): void
    {
        self::$auth->register('scoped@example.com', 'secret', [
            'roles' => ['admin'],
        ]);

        self::$auth->login('scoped@example.com', 'secret');

        $this->assertTrue(self::$auth->user_can('admin'));
        $this->assertFalse(self::$auth->user_can('operator'));

        $current = self::$auth->user();
        $this->assertSame(['admin'], $current['roles']);
    }

    public function testUserCanRevalidatesRolesAfterChangesOutsideSession(): void
    {
        // Preserve an independent active admin while revoking this user's role.
        self::$auth->register('role-refresh-backup@example.com', 'secret', ['roles' => ['admin']]);
        $user = self::$auth->register('role-refresh@example.com', 'secret', [
            'roles' => ['admin'],
        ]);
        self::$auth->login('role-refresh@example.com', 'secret');
        $this->assertTrue(self::$auth->user_can('admin'));

        // Updating a user does not update the existing session by itself.
        self::$auth->update($user['id'], ['roles' => ['editor']]);
        $this->assertSame(['admin'], self::$auth->user()['roles']);

        $this->assertFalse(self::$auth->user_can('admin'));
        $this->assertTrue(self::$auth->user_can('editor'));
        $this->assertSame(['editor'], self::$auth->user()['roles']);
        $this->assertTrue(self::$auth->check());

        // Revocations and grants are both visible on the next permission check.
        self::$auth->update($user['id'], ['roles' => []]);
        $this->assertFalse(self::$auth->user_can('editor'));
        $this->assertSame([], self::$auth->user()['roles']);
    }

    public function testUserCanRejectsSuspendedAccountForAllCheckModes(): void
    {
        self::$auth->register('suspend-backup-admin@example.com', 'secret', ['roles' => ['admin']]);
        $user = self::$auth->register('suspended-permissions@example.com', 'secret', [
            'roles' => ['admin'],
        ]);
        $sessionUser = self::$auth->login('suspended-permissions@example.com', 'secret');

        self::$db->insert('item_users', [
            'user_id' => $user['id'],
            'item_id' => 7,
            'ability' => 'manage',
        ]);
        self::$db->insert('user_delegations', [
            'user_id' => $user['id'],
            'target_user_id' => 123,
            'ability' => 'manage',
        ]);
        $this->assertTrue(self::$auth->user_can('admin'));
        $this->assertTrue(self::$auth->user_can('manage', 123));
        $this->assertTrue(self::$auth->user_can('manage', 'item', 7));
        $this->assertSame([7], self::$auth->user_can('manage', 'item'));

        self::$auth->update($user['id'], ['disabled_at' => '2026-10-20 12:00:00']);
        $sessionKey = self::$auth->params['session_key'];

        // Each restored snapshot represents a different pre-existing session.
        $_SESSION[$sessionKey] = $sessionUser;
        $this->assertFalse(self::$auth->user_can('admin'));
        $this->assertFalse(self::$auth->check());

        $_SESSION[$sessionKey] = $sessionUser;
        $this->assertFalse(self::$auth->user_can('manage', 123));
        $this->assertFalse(self::$auth->check());

        $_SESSION[$sessionKey] = $sessionUser;
        $this->assertFalse(self::$auth->user_can('manage', 'item', 7));
        $this->assertFalse(self::$auth->check());

        $_SESSION[$sessionKey] = $sessionUser;
        $this->assertSame([], self::$auth->user_can('manage', 'item'));
        $this->assertFalse(self::$auth->check());
    }

    public function testUserCanRejectsSessionForDeletedUser(): void
    {
        self::$auth->register('delete-backup-admin@example.com', 'secret', ['roles' => ['admin']]);
        $user = self::$auth->register('deleted-permissions@example.com', 'secret', [
            'roles' => ['admin'],
        ]);
        $sessionUser = self::$auth->login('deleted-permissions@example.com', 'secret');

        self::$auth->logout();
        self::$auth->delete($user['id']);

        // A separate browser still carries an old session snapshot.
        $_SESSION[self::$auth->params['session_key']] = $sessionUser;
        $this->assertFalse(self::$auth->user_can('admin'));
        $this->assertFalse(self::$auth->check());
    }

    public function testUpdateRolesReplacesAssignments(): void
    {
        $user = self::$auth->register('roles@example.com', 'secret', [
            'name' => 'Before',
            'roles' => ['partner'],
        ]);

        self::$auth->update($user['id'], ['name' => 'After', 'roles' => ['operator', 'admin']]);
        $reloaded = self::$auth->get($user['id']);

        $this->assertSame('After', $reloaded['name']);
        $this->assertSame(['admin', 'operator'], $reloaded['roles']);
    }

    public function testUpdateRollsBackUserFieldsRoleDefinitionsAndMembershipsOnFailure(): void
    {
        $user = self::$auth->register('rollback-roles@example.com', 'secret', [
            'name' => 'Before',
            'roles' => ['partner'],
        ]);

        // Fail only during membership insertion, after the user update,
        // new role creation and old membership deletion have run.
        self::$db->query(
            "CREATE TRIGGER auth_fail_role_assignment
             BEFORE INSERT ON auth_user_role
             BEGIN
                 SELECT RAISE(ABORT, 'forced role synchronization failure');
             END"
        )->exec();

        $failure = null;
        try {
            self::$auth->update($user['id'], [
                'name' => 'After',
                'roles' => ['operator'],
            ]);
        } catch (\Throwable $exception) {
            $failure = $exception;
        } finally {
            self::$db->query('DROP TRIGGER auth_fail_role_assignment')->exec();
        }

        $this->assertNotNull($failure, 'A failed role insertion must abort the update');
        $reloaded = self::$auth->get($user['id']);
        $this->assertSame('Before', $reloaded['name']);
        $this->assertSame(['partner'], $reloaded['roles']);
        $this->assertSame(['partner'], self::$auth->get_roles());
    }

    public function testGetUsersByRoleReturnsOnlyUsersWithMatchingRole(): void
    {
        $admin = self::$auth->register('admin@example.com', 'secret', [
            'name' => 'Admin',
            'roles' => ['admin', 'operator'],
        ]);
        self::$auth->register('viewer@example.com', 'secret', [
            'name' => 'Viewer',
            'roles' => ['viewer'],
        ]);

        $admins = self::$auth->get_users_by_role('admin');

        $this->assertCount(1, $admins);
        $this->assertSame($admin['id'], $admins[0]['id']);
        $this->assertSame(['admin', 'operator'], $admins[0]['roles']);
    }

    public function testUserCanChecksDelegationForSpecificUser(): void
    {
        $actor = self::$auth->register('owner@example.com', 'secret');
        $target = self::$auth->register('target@example.com', 'secret');
        self::$auth->login('owner@example.com', 'secret');

        self::$db->insert('user_delegations', [
            'user_id' => $actor['id'],
            'target_user_id' => $target['id'],
            'ability' => 'admin',
        ]);

        $this->assertTrue(self::$auth->user_can('admin', (int) $target['id']));
        $this->assertFalse(self::$auth->user_can('manage', (int) $target['id']));
    }

    public function testUserCanChecksResourceAndListsResourceIds(): void
    {
        $actor = self::$auth->register('manager@example.com', 'secret');
        self::$auth->login('manager@example.com', 'secret');

        self::$db->insert('item_users', [
            'user_id' => $actor['id'],
            'item_id' => 10,
            'ability' => 'manage',
        ]);
        self::$db->insert('item_users', [
            'user_id' => $actor['id'],
            'item_id' => 3,
            'ability' => 'manage',
        ]);
        self::$db->insert('item_users', [
            'user_id' => $actor['id'],
            'item_id' => 3,
            'ability' => 'manage',
        ]);
        self::$db->insert('item_users', [
            'user_id' => $actor['id'],
            'item_id' => 12,
            'ability' => 'view',
        ]);

        $this->assertTrue(self::$auth->user_can('manage', 'item', 10));
        $this->assertFalse(self::$auth->user_can('manage', 'item', 12));
        $this->assertSame([3, 10], self::$auth->user_can('manage', 'item'));
        $this->assertSame([12], self::$auth->user_can('view', 'item'));
    }

    public function testUserCanReturnsFalseOrEmptyWhenUnauthenticatedForRelationModes(): void
    {
        self::$auth->register('anon@example.com', 'secret');
        $this->assertFalse(self::$auth->user_can('manage'));
        $this->assertFalse(self::$auth->user_can('manage', 1));
        $this->assertFalse(self::$auth->user_can('manage', 'item', 1));
        $this->assertSame([], self::$auth->user_can('manage', 'item'));
    }

    public function testUserCanGlobalCheckDoesNotReadRelationshipRows(): void
    {
        $actor = self::$auth->register('owner@example.com', 'secret');
        self::$auth->login('owner@example.com', 'secret');

        self::$db->insert('item_users', [
            'user_id' => $actor['id'],
            'item_id' => 10,
            'ability' => 'admin',
        ]);

        $this->assertFalse(self::$auth->user_can('admin'));
        $this->assertTrue(self::$auth->user_can('admin', 'item', 10));
    }

    public function testUserCanSupportsRoleBasedRelationshipMapping(): void
    {
        self::$db->query(
            'CREATE TABLE IF NOT EXISTS item_members (
                user_id INTEGER NOT NULL,
                item_id INTEGER NOT NULL,
                role TEXT NOT NULL
            )'
        )->exec();
        self::$db->query('DELETE FROM item_members')->exec();

        $roleAuth = new DBAuth(self::$db, [
            'table' => 'auth_user',
            'credentials_table' => 'auth_credentials',
            'created' => 'created',
            'token' => 'token',
            'credentials_last_login' => 'last_login',
            'roles' => 'roles',
            'roles_table' => 'auth_role',
            'user_roles_table' => 'auth_user_role',
            'relations' => [
                'item' => [
                    'table' => 'item_members',
                    'subject_key' => 'user_id',
                    'target_key' => 'item_id',
                    'role_key' => 'role',
                    'role_abilities' => [
                        'owner' => ['manage', 'view'],
                        'staff' => ['view'],
                    ],
                ],
            ],
        ]);

        $actor = $roleAuth->register('rolemap@example.com', 'secret');
        $roleAuth->login('rolemap@example.com', 'secret');

        self::$db->insert('item_members', [
            'user_id' => $actor['id'],
            'item_id' => 20,
            'role' => 'owner',
        ]);
        self::$db->insert('item_members', [
            'user_id' => $actor['id'],
            'item_id' => 22,
            'role' => 'staff',
        ]);

        $this->assertTrue($roleAuth->user_can('manage', 'item', 20));
        $this->assertFalse($roleAuth->user_can('manage', 'item', 22));
        $this->assertSame([20, 22], $roleAuth->user_can('view', 'item'));
    }

    public function testGetHydratesRelationWithEagerTrue(): void
    {
        $eagerAuth = new DBAuth(self::$db, [
            'table' => 'auth_user',
            'credentials_table' => 'auth_credentials',
            'created' => 'created',
            'token' => 'token',
            'credentials_last_login' => 'last_login',
            'roles' => 'roles',
            'roles_table' => 'auth_role',
            'user_roles_table' => 'auth_user_role',
            'relations' => [
                'item' => [
                    'table' => 'item_users',
                    'subject_key' => 'user_id',
                    'target_key' => 'item_id',
                    'ability_key' => 'ability',
                    'eager' => true,
                ],
            ],
        ]);

        $user = $eagerAuth->register('eager1@example.com', 'secret');
        self::$db->insert('item_users', ['user_id' => $user['id'], 'item_id' => 4, 'ability' => 'view']);
        self::$db->insert('item_users', ['user_id' => $user['id'], 'item_id' => 8, 'ability' => 'manage']);

        $loaded = $eagerAuth->get($user['id']);
        $this->assertArrayHasKey('item', $loaded);
        $ids = array_values(array_map(fn (array $item): int => (int) $item['item_id'], $loaded['item']));
        sort($ids);
        $this->assertSame([4, 8], $ids);
    }

    public function testEagerRelationHydrationDoesNotIncludeOtherUsersRowsForSharedTarget(): void
    {
        $eagerAuth = new DBAuth(self::$db, [
            'table' => 'auth_user',
            'credentials_table' => 'auth_credentials',
            'created' => 'created',
            'token' => 'token',
            'credentials_last_login' => 'last_login',
            'roles' => 'roles',
            'roles_table' => 'auth_role',
            'user_roles_table' => 'auth_user_role',
            'relations' => [
                'item' => [
                    'table' => 'item_users',
                    'subject_key' => 'user_id',
                    'target_key' => 'item_id',
                    'ability_key' => 'ability',
                    'eager' => true,
                ],
            ],
        ]);

        $alice = $eagerAuth->register('eager-alice@example.com', 'secret');
        $bob = $eagerAuth->register('eager-bob@example.com', 'secret');

        self::$db->insert('item_users', [
            'user_id' => $alice['id'],
            'item_id' => 42,
            'ability' => 'view',
        ]);
        self::$db->insert('item_users', [
            'user_id' => $bob['id'],
            'item_id' => 42,
            'ability' => 'manage',
        ]);

        $loaded = $eagerAuth->get($alice['id']);

        $this->assertCount(1, $loaded['item']);
        $this->assertSame((int) $alice['id'], (int) $loaded['item'][0]['user_id']);
        $this->assertSame(42, (int) $loaded['item'][0]['item_id']);
        $this->assertSame('view', $loaded['item'][0]['ability']);
    }

    public function testGetHydratesRelationWithEagerArrayAsSelectParams(): void
    {
        $eagerAuth = new DBAuth(self::$db, [
            'table' => 'auth_user',
            'credentials_table' => 'auth_credentials',
            'created' => 'created',
            'token' => 'token',
            'credentials_last_login' => 'last_login',
            'roles' => 'roles',
            'roles_table' => 'auth_role',
            'user_roles_table' => 'auth_user_role',
            'relations' => [
                'item' => [
                    'table' => 'item_users',
                    'subject_key' => 'user_id',
                    'target_key' => 'item_id',
                    'ability_key' => 'ability',
                    'eager' => ['order' => 'item_id DESC'],
                ],
            ],
        ]);

        $user = $eagerAuth->register('eager2@example.com', 'secret');
        self::$db->insert('item_users', ['user_id' => $user['id'], 'item_id' => 3, 'ability' => 'view']);
        self::$db->insert('item_users', ['user_id' => $user['id'], 'item_id' => 9, 'ability' => 'view']);

        $loaded = $eagerAuth->get($user['id']);
        $ids = array_values(array_map(fn (array $item): int => (int) $item['item_id'], $loaded['item']));
        $this->assertSame([9, 3], $ids);
    }

    public function testUserCanThrowsForInvalidSignatureAndUnknownRelation(): void
    {
        self::$auth->register('owner@example.com', 'secret');
        self::$auth->login('owner@example.com', 'secret');

        $this->expectException(\InvalidArgumentException::class);
        self::$auth->user_can('manage', 'item', '1');
    }

    public function testUserCanThrowsForUnknownRelationType(): void
    {
        self::$auth->register('owner@example.com', 'secret');
        self::$auth->login('owner@example.com', 'secret');

        $this->expectException(\InvalidArgumentException::class);
        self::$auth->user_can('manage', 'invoice', 1);
    }

    public function testRoleTablesMustBeConfiguredTogether(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        new DBAuth(self::$db, [
            'table' => 'auth_user',
            'credentials_table' => 'auth_credentials',
            'roles_table' => 'auth_role',
            'user_roles_table' => null,
        ]);
    }

    public function testSuspendedUserCannotLoginAndExistingSessionIsInvalidated(): void
    {
        $user = self::$auth->register('suspended@example.com', 'secret');
        self::$auth->login('suspended@example.com', 'secret');
        self::$auth->update($user['id'], ['disabled_at' => '2026-07-25 12:00:00']);

        $this->assertFalse(self::$auth->revalidate());
        $this->assertFalse(self::$auth->check());

        $this->expectException(AuthException::class);
        $this->expectExceptionCode(401);
        self::$auth->login('suspended@example.com', 'secret');
    }

    public function testVerificationTokensArePerCredentialInSqlite(): void
    {
        $user = self::$auth->register('account@example.com', 'secret');
        self::$auth->create_credential($user['id'], 'email', 'account@example.com');
        self::$auth->create_credential($user['id'], 'phone', '+5511888888888');

        $emailToken = self::$auth->issue_credential_token($user['id'], 'email', 'account@example.com');
        $phoneToken = self::$auth->issue_credential_token($user['id'], 'phone', '+5511888888888');

        $stored = self::$auth->get_credential('email', 'account@example.com');
        $this->assertSame(hash('sha256', $emailToken), $stored['token']);
        $this->assertNotSame($emailToken, $stored['token']);
        $this->assertFalse(self::$auth->verify_credential_token('email', 'account@example.com', $phoneToken));
        $this->assertFalse(self::$auth->verify_credential_token('phone', '+5511888888888', $emailToken));

        $this->assertTrue(self::$auth->verify_credential_token('email', 'account@example.com', $emailToken));
        $this->assertFalse(self::$auth->verify_credential_token('email', 'account@example.com', $emailToken));
        $this->assertNotEmpty(self::$auth->get_credential('email', 'account@example.com')['verified_at']);
        $this->assertNull(self::$auth->get_credential('email', 'account@example.com')['token']);
        $this->assertNull(self::$auth->get_credential('phone', '+5511888888888')['verified_at']);
        $this->assertTrue(self::$auth->verify_credential_token('phone', '+5511888888888', $phoneToken));

        $listed = self::$auth->get_credentials($user['id']);
        foreach ($listed as $credential) {
            $this->assertArrayNotHasKey('token', $credential);
            $this->assertArrayNotHasKey('token_expires_at', $credential);
        }
    }

    public function testVerificationTokenExpiresAndOnlyOwnerCanIssue(): void
    {
        $owner = self::$auth->register('owner@example.com', 'secret');
        $other = self::$auth->register('other@example.com', 'secret');
        self::$auth->create_credential($owner['id'], 'email', 'owner@example.com');

        try {
            self::$auth->issue_credential_token($other['id'], 'email', 'owner@example.com');
            $this->fail('A different user issued verification for this credential');
        } catch (UserException $e) {
            $this->assertSame(404, $e->getCode());
        }

        $token = self::$auth->issue_credential_token($owner['id'], 'email', 'owner@example.com');
        self::$db->update('auth_credentials', [
            'token_expires_at' => date('Y-m-d H:i:s', time() - 60),
        ], ['provider' => 'email', 'uid' => 'owner@example.com']);

        $this->assertFalse(self::$auth->verify_credential_token('email', 'owner@example.com', $token));
        $this->assertNull(self::$auth->get_credential('email', 'owner@example.com')['verified_at']);
    }

    /**
     * An expiry changed after credential lookup must invalidate the pending
     * compare-and-swap rather than marking the account verified.
     */
    public function testVerificationRejectsExpiryChangedBetweenReadAndUpdate(): void
    {
        [$db, $auth, $token] = $this->verificationRaceFixture();
        $db->beforeVerificationUpdate = static function () use ($db): void {
            $db->update('auth_credentials', [
                'token_expires_at' => date('Y-m-d H:i:s', time() - 60),
            ], ['provider' => 'email', 'uid' => 'race@example.com']);
        };

        $this->assertFalse($auth->verify_credential_token('email', 'race@example.com', $token));
        $credential = $auth->get_credential('email', 'race@example.com');
        $this->assertNull($credential['verified_at']);
        $this->assertSame(hash('sha256', $token), $credential['token']);
    }

    /**
     * An expiry that passes during the database write must roll back the
     * successful compare-and-swap; simply matching the old expiry is not enough.
     */
    public function testVerificationRollsBackIfTokenExpiresDuringUpdate(): void
    {
        [$db, $auth, $token] = $this->verificationRaceFixture(1);
        $deadline = $auth->get_credential('email', 'race@example.com')['token_expires_at'];
        $db->beforeVerificationUpdate = static function () use ($deadline): void {
            while (date('Y-m-d H:i:s') <= $deadline) {
                usleep(100000);
            }
        };

        $this->assertFalse($auth->verify_credential_token('email', 'race@example.com', $token));
        $credential = $auth->get_credential('email', 'race@example.com');
        $this->assertNull($credential['verified_at']);
        $this->assertSame(hash('sha256', $token), $credential['token']);
        $this->assertSame($deadline, $credential['token_expires_at']);
    }

    /** @return array{DBAuthExpiryRaceDB, DBAuth, string} */
    private function verificationRaceFixture(int $ttl = 3600): array
    {
        $db = new DBAuthExpiryRaceDB('sqlite::memory:');
        $db->query(
            'CREATE TABLE auth_credentials (
                uid TEXT NOT NULL,
                provider TEXT NOT NULL,
                user_id INTEGER NOT NULL,
                token TEXT NULL,
                token_expires_at TEXT NULL,
                verified_at TEXT NULL,
                PRIMARY KEY(uid, provider)
            )'
        )->exec();

        $token = bin2hex(random_bytes(16));
        $db->insert('auth_credentials', [
            'uid' => 'race@example.com',
            'provider' => 'email',
            'user_id' => 1,
            'token' => hash('sha256', $token),
            'token_expires_at' => date('Y-m-d H:i:s', time() + $ttl),
            'verified_at' => null,
        ]);
        $auth = new DBAuth($db, [
            'credentials_table' => 'auth_credentials',
            'roles_table' => null,
            'user_roles_table' => null,
        ]);
        return [$db, $auth, $token];
    }

    public function testCredentialRenameInvalidatesPriorVerification(): void
    {
        $owner = self::$auth->register('owner@example.com', 'secret');
        self::$auth->create_credential($owner['id'], 'phone', '+5511888888888');
        $token = self::$auth->issue_credential_token($owner['id'], 'phone', '+5511888888888');
        $this->assertTrue(self::$auth->verify_credential_token('phone', '+5511888888888', $token));
        $renamed = self::$auth->rename_credential(
            $owner['id'], 'phone', '+5511888888888', 'phone', '+5511999999999'
        );
        $this->assertNull($renamed['verified_at']);
        $this->assertNull($renamed['token']);
        $this->assertNull($renamed['token_expires_at']);
    }

    public function testCredentialLifecycleEnforcesOwnershipUniquenessAndLastCredential(): void
    {
        $alice = self::$auth->register('alice@example.com', 'secret');
        $bob = self::$auth->register('bob@example.com', 'secret');
        self::$auth->create_credential($alice['id'], 'local', 'alice.secondary@example.com');
        $renamed = self::$auth->rename_credential(
            $alice['id'],
            'local',
            'alice.secondary@example.com',
            'local',
            'alice.renamed@example.com'
        );
        $this->assertSame('alice.renamed@example.com', $renamed['uid']);
        self::$auth->delete_credential($alice['id'], 'local', 'alice.renamed@example.com');

        try {
            self::$auth->create_credential($bob['id'], 'local', 'alice@example.com');
            $this->fail('Expected duplicate credential rejection');
        } catch (UserException $exception) {
            $this->assertSame(409, $exception->getCode());
        }

        $this->expectException(UserException::class);
        $this->expectExceptionCode(409);
        self::$auth->delete_credential($alice['id'], 'local', 'alice@example.com');
    }


    public function testCredentialDeletionKeepsAtLeastOneCredential(): void
    {
        $user = self::$auth->register('delete-credential@example.com', 'secret');
        self::$auth->create_credential($user['id'], 'phone', '+5511990000011');

        $this->assertTrue(self::$auth->delete_credential($user['id'], 'phone', '+5511990000011'));
        $this->assertCount(1, self::$auth->get_credentials($user['id']));
        $this->assertNotFalse(self::$auth->get_credential('local', 'delete-credential@example.com'));
        $this->assertFalse(self::$auth->get_credential('phone', '+5511990000011'));

        try {
            self::$auth->delete_credential($user['id'], 'local', 'delete-credential@example.com');
            $this->fail('Deleted the last remaining credential');
        } catch (UserException $exception) {
            $this->assertSame(409, $exception->getCode());
        }
        $this->assertCount(1, self::$auth->get_credentials($user['id']));
    }

    public function testCompetingCredentialDeletionRecountsAfterPerUserLock(): void
    {
        // Two separate DB connections model independent requests. The second
        // deletion commits before the first acquires its user-row lock.
        $path = tempnam(sys_get_temp_dir(), 'auth-credential-race-');
        $this->assertNotFalse($path);

        try {
            $firstDB = new class('sqlite:' . $path) extends DB {
                public ?\Closure $beforeUserLock = null;

                public function update(string $table, array $data, ?array $where = null): int
                {
                    if ($table === 'race_user' && $this->beforeUserLock !== null) {
                        $callback = $this->beforeUserLock;
                        $this->beforeUserLock = null;
                        $callback();
                    }
                    return parent::update($table, $data, $where);
                }
            };
            $firstDB->query(
                'CREATE TABLE race_user (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    uuid TEXT NOT NULL UNIQUE,
                    name TEXT,
                    password TEXT
                )'
            )->exec();
            $firstDB->query(
                'CREATE TABLE race_credentials (
                    uid TEXT NOT NULL,
                    provider TEXT NOT NULL,
                    user_id INTEGER NOT NULL,
                    profile TEXT,
                    PRIMARY KEY(uid, provider)
                )'
            )->exec();

            $options = [
                'table' => 'race_user',
                'credentials_table' => 'race_credentials',
                'roles_table' => null,
                'user_roles_table' => null,
                'created' => null,
                'credentials_created' => null,
                'credentials_last_login' => null,
            ];
            $auth1 = new DBAuth($firstDB, $options);
            $user = $auth1->register('race-owner@example.com', 'secret');
            $auth1->create_credential($user['id'], 'phone', '+5511990000022');

            $secondDB = new DB('sqlite:' . $path);
            $auth2 = new DBAuth($secondDB, $options);
            $firstDB->beforeUserLock = static function () use ($auth2, $user): void {
                $auth2->delete_credential($user['id'], 'phone', '+5511990000022');
            };

            try {
                $auth1->delete_credential($user['id'], 'local', 'race-owner@example.com');
                $this->fail('A stale credential count allowed both deletions');
            } catch (UserException $exception) {
                $this->assertSame(409, $exception->getCode());
            }

            $this->assertFalse($auth1->get_credential('phone', '+5511990000022'));
            $this->assertNotFalse($auth1->get_credential('local', 'race-owner@example.com'));
            $this->assertCount(1, $auth1->get_credentials($user['id']));
        } finally {
            unset($auth1, $auth2, $firstDB, $secondDB);
            unlink($path);
        }
    }

    public function testUserDeletionCleansDelegationsButLeavesApplicationAssociationsToApplication(): void
    {
        $actor = self::$auth->register('actor@example.com', 'secret');
        $target = self::$auth->register('target@example.com', 'secret');
        self::$db->insert('managed_items', ['user_id' => $target['id'], 'item_id' => 3]);
        self::$db->insert('item_users', [
            'user_id' => $target['id'],
            'item_id' => 3,
            'ability' => 'manage',
        ]);

        // Auth-owned delegation cleanup covers both the subject and target.
        self::$db->insert('user_delegations', [
            'user_id' => $actor['id'],
            'target_user_id' => $target['id'],
            'ability' => 'manage',
        ]);
        self::$db->insert('user_delegations', [
            'user_id' => $target['id'],
            'target_user_id' => $actor['id'],
            'ability' => 'view',
        ]);

        self::$auth->delete($target['id']);
        $this->assertSame(0, self::$db->count('user_delegations', []));
        $this->assertSame(1, self::$db->count('managed_items', []));
        $this->assertSame(1, self::$db->count('item_users', []));
    }

    public function testUserDeletionDoesNotCleanUnownedRelationsEvenWhenTargetIsUser(): void
    {
        $auth = new DBAuth(self::$db, [
            'table' => 'auth_user',
            'credentials_table' => 'auth_credentials',
            'created' => 'created',
            'roles_table' => 'auth_role',
            'user_roles_table' => 'auth_user_role',
            'relations' => [
                'user' => [
                    'table' => 'user_delegations',
                    'subject_key' => 'user_id',
                    'target_key' => 'target_user_id',
                    'ability_key' => 'ability',
                    'target_is_user' => true,
                    // No auth_owned flag: application remains responsible.
                ],
            ],
        ]);

        $actor = $auth->register('actor@example.com', 'secret');
        $target = $auth->register('target@example.com', 'secret');
        self::$db->insert('user_delegations', [
            'user_id' => $actor['id'],
            'target_user_id' => $target['id'],
            'ability' => 'manage',
        ]);
        self::$db->insert('user_delegations', [
            'user_id' => $target['id'],
            'target_user_id' => $actor['id'],
            'ability' => 'view',
        ]);

        $this->assertTrue($auth->delete($target['id']));
        $this->assertSame(2, self::$db->count('user_delegations', []));
        $this->assertFalse($auth->get_credential('local', 'target@example.com'));
    }

    public function testDbAuthSessionContextReloadsApplicationAssignments(): void
    {
        $auth = new DBAuth(self::$db, [
            'table' => 'auth_user',
            'credentials_table' => 'auth_credentials',
            'created' => 'created',
            'token' => 'token',
            'roles_table' => 'auth_role',
            'user_roles_table' => 'auth_user_role',
            'user_context_callback' => function (array $user): array {
                $rows = self::$db->select(
                    'managed_items',
                    ['user_id' => $user['id']],
                    ['order' => 'item_id']
                )->all();
                return ['venues' => array_map(
                    fn (array $row): int => (int) $row['item_id'],
                    $rows
                )];
            },
        ]);

        $user = $auth->register('app-context@example.com', 'secret');
        self::$db->insert('managed_items', ['user_id' => $user['id'], 'item_id' => 4]);
        $login = $auth->login('app-context@example.com', 'secret');
        $this->assertSame(['venues' => [4]], $login['context']);

        self::$db->insert('managed_items', ['user_id' => $user['id'], 'item_id' => 9]);
        $this->assertSame(['venues' => [4]], $auth->user()['context']);
        $this->assertTrue($auth->revalidate());
        $this->assertSame(['venues' => [4, 9]], $auth->user()['context']);
        $controller = new AuthController($auth);
        $this->assertSame(['venues' => [4, 9]], $controller->index()['context']);
    }

    public function testRoleNamesAndCredentialUidSearchAreNormalized(): void
    {
        self::$auth->register('searchable@example.com', 'secret', ['roles' => ['partner']]);
        $this->assertSame(['partner'], self::$auth->get_roles());

        $result = self::$auth->query(['q' => 'searchable@example.com', 'size' => 10]);
        $this->assertSame(1, $result->total());
        $this->assertSame('searchable@example.com', $result[0]['credentials'][0]['uid']);
    }
    public function testVerifiedOAuthRegistrationRollsBackFailedCredentialInsertAndCanRetry(): void
    {
        require_once __DIR__ . '/OAuthTestProvider.php';

        $db = new class('sqlite::memory:') extends DB {
            public bool $failVerifiedCredentialInsert = true;

            public function insert(string $table, array $data): ?string
            {
                if ($table === 'user_credentials'
                    && !empty($data['verified_at'])
                    && $this->failVerifiedCredentialInsert) {
                    throw new \RuntimeException('Simulated verified OAuth credential insert failure');
                }
                return parent::insert($table, $data);
            }
        };
        $db->query(
            'CREATE TABLE user (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                uuid TEXT NOT NULL UNIQUE,
                name TEXT,
                image TEXT,
                created TEXT,
                password TEXT,
                token TEXT,
                token_expires_at TEXT
            )'
        )->exec();
        $db->query(
            'CREATE TABLE user_credentials (
                uid TEXT NOT NULL,
                provider TEXT NOT NULL,
                user_id INTEGER NOT NULL,
                profile TEXT,
                token TEXT,
                token_expires_at TEXT,
                verified_at TEXT,
                last_login TEXT,
                created TEXT,
                PRIMARY KEY(uid, provider)
            )'
        )->exec();

        $auth = new DBAuth($db, [
            'roles_table' => null,
            'user_roles_table' => null,
        ]);
        $controller = new class($auth, [
            'test' => [
                'clientId' => 'test-client',
                'clientSecret' => 'test-secret',
                'redirectUri' => 'https://example.test/oauth/test',
            ],
        ]) extends \Objectiveweb\Auth\Controller\OAuthController {
            protected function redirect(string $location): void
            {
                // Do not exit PHPUnit on OAuth redirects.
            }
        };

        \League\OAuth2\Client\Provider\Test::$resourceOwner = new class {
            public function getId(): string { return 'atomic-verified-subject'; }
            public function toArray(): array { return ['name' => 'Atomic OAuth']; }
        };
        \League\OAuth2\Client\Provider\Test::$state = 'test-oauth-state';

        $previousServer = $_SERVER;
        try {
            // Provider authentication has succeeded; the user chooses to
            // create a new account. The credential INSERT then fails.
            $controller->get('test', []);
            $controller->get('test', [
                'code' => 'oauth-code', 'state' => 'test-oauth-state',
            ]);
            $_SERVER['REQUEST_METHOD'] = 'POST';
            $_SERVER['CONTENT_TYPE'] = 'application/json';
            $_SERVER['HTTP_X_CSRF_TOKEN'] = $controller->getPendingAccount()['_csrf'];

            try {
                $controller->postCreateAccount(['name' => 'Atomic OAuth']);
                $this->fail('A simulated credential INSERT failure was ignored');
            } catch (\RuntimeException $e) {
                $this->assertSame('Simulated verified OAuth credential insert failure', $e->getMessage());
            }

            // Both user and credential must roll back. The consumed pending
            // choice cannot be replayed and no authenticated session exists.
            $this->assertSame(0, $db->count('user', []));
            $this->assertSame(0, $db->count('user_credentials', []));
            $this->assertFalse($auth->check());
            $this->assertArrayNotHasKey('oauth2pending', $_SESSION);

            // Retry after a fresh provider authorization: no orphan remains
            // to block creation, and the credential is verified at commit.
            $db->failVerifiedCredentialInsert = false;
            $controller->get('test', []);
            $controller->get('test', [
                'code' => 'oauth-code', 'state' => 'test-oauth-state',
            ]);
            $_SERVER['HTTP_X_CSRF_TOKEN'] = $controller->getPendingAccount()['_csrf'];
            $created = $controller->postCreateAccount(['name' => 'Atomic OAuth']);

            $this->assertSame('created', $created['status']);
            $this->assertTrue($auth->check());
            $this->assertSame(1, $db->count('user', []));
            $this->assertSame(1, $db->count('user_credentials', []));
            $credential = $auth->get_credential('test', 'atomic-verified-subject');
            $this->assertSame($created['user']['id'], $credential['user_id']);
            $this->assertNotEmpty($credential['verified_at']);
            $this->assertNull($credential['token']);
        } finally {
            $_SERVER = $previousServer;
        }
    }

    public function testUnverifiedExternalRegistrationDoesNotImplicitlyTrustCredential(): void
    {
        $user = self::$auth->register([
            'uid' => 'unverified-provider-subject',
            'provider' => 'example',
            'name' => 'Not Yet Verified',
        ]);
        $this->assertNull(
            self::$auth->get_credential('example', 'unverified-provider-subject')['verified_at']
        );

        try {
            self::$auth->register_verified_credential([
                'uid' => 'invalid-local-subject',
                'provider' => 'local',
            ]);
            $this->fail('Local identity was incorrectly accepted as a verified OAuth account');
        } catch (UserException $e) {
            $this->assertSame(400, $e->getCode());
        }
        $this->assertCount(1, self::$db->select('auth_user')->all());
    }

    public function testOAuthAccountChoiceLinksExistingUserWithSqlite(): void
    {
        require_once __DIR__ . '/OAuthTestProvider.php';
        $local = self::$auth->register('sqlite-user@example.com', 'secret', [
            'name' => 'Existing User',
        ]);

        \League\OAuth2\Client\Provider\Test::$resourceOwner = new class {
            public function getId(): string { return 'sqlite-oauth-subject'; }
            public function getName(): string { return 'OAuth Profile'; }
            public function getEmail(): string { return 'sqlite-user@example.com'; }
            public function toArray(): array { return ['id' => 'sqlite-oauth-subject']; }
        };
        \League\OAuth2\Client\Provider\Test::$state = 'test-oauth-state';

        $controller = new class (self::$auth, [
            'test' => [
                'clientId' => 'test-client',
                'clientSecret' => 'test-secret',
                'redirectUri' => 'https://example.test/oauth/test',
            ],
        ]) extends \Objectiveweb\Auth\Controller\OAuthController {
            public ?string $redirectedTo = null;
            protected function redirect(string $location): void
            {
                $this->redirectedTo = $location;
            }
        };

        $controller->get('test', []);
        $controller->get('test', [
            'code' => 'oauth-code', 'state' => 'test-oauth-state',
        ]);
        $this->assertSame('/?oauth=choose-account', $controller->redirectedTo);
        $this->assertFalse(self::$auth->check());
        $this->assertFalse(self::$auth->get_credential('test', 'sqlite-oauth-subject'));

        $choice = $controller->getPendingAccount();
        $_SERVER['REQUEST_METHOD'] = 'POST';
        $_SERVER['CONTENT_TYPE'] = 'application/json';
        $_SERVER['HTTP_X_CSRF_TOKEN'] = $choice['_csrf'];
        $result = $controller->postExistingAccount([
            'uid' => 'sqlite-user@example.com',
            'password' => 'secret',
        ]);
        $this->assertSame('linked', $result['status']);
        $this->assertSame($local['id'], $result['user']['id']);
        $credential = self::$auth->get_credential('test', 'sqlite-oauth-subject');
        $this->assertSame($local['id'], $credential['user_id']);
        $this->assertNotEmpty($credential['verified_at']);
        $this->assertArrayNotHasKey('oauth2pending', $_SESSION);
        $this->assertCount(1, self::$db->select('auth_user')->all());
        unset($_SERVER['REQUEST_METHOD'], $_SERVER['CONTENT_TYPE'], $_SERVER['HTTP_X_CSRF_TOKEN']);
    }

    public function testExistingAccountOAuthLinkRollsBackFailedInsertAndCanRetry(): void
    {
        [$db, $auth] = $this->oauthAtomicLinkFixture();
        $owner = $auth->register('link-owner@example.com', 'secret');
        $controller = $this->oauthAtomicLinkController($auth);
        \League\OAuth2\Client\Provider\Test::$resourceOwner = new class {
            public function getId(): string { return 'link-subject'; }
            public function toArray(): array { return ['name' => 'OAuth Link Profile']; }
        };

        $originalServer = $_SERVER;
        try {
            $controller->get('test', []);
            $controller->get('test', ['code' => 'oauth-code', 'state' => 'test-oauth-state']);
            $_SERVER['REQUEST_METHOD'] = 'POST';
            $_SERVER['CONTENT_TYPE'] = 'application/json';
            $_SERVER['HTTP_X_CSRF_TOKEN'] = $controller->getPendingAccount()['_csrf'];

            // SQL INSERT succeeds and then the injected exception fires.
            // Rollback must remove that row while preserving the local user.
            $db->failAfterCredentialInsert = true;
            try {
                $controller->postExistingAccount([
                    'uid' => 'link-owner@example.com',
                    'password' => 'secret',
                ]);
                $this->fail('A partially committed OAuth identity was accepted');
            } catch (\RuntimeException $exception) {
                $this->assertSame('Simulated post-insert OAuth link failure', $exception->getMessage());
            }
            $this->assertSame(1, $db->count('user', []));
            $this->assertSame(1, $db->count('user_credentials', []));
            $this->assertFalse($auth->get_credential('test', 'link-subject'));
            $this->assertFalse($auth->check());
            $this->assertArrayNotHasKey('oauth2pending', $_SESSION);

            // A fresh provider authorization can now retry the link.
            $controller->get('test', []);
            $controller->get('test', ['code' => 'oauth-code', 'state' => 'test-oauth-state']);
            $_SERVER['HTTP_X_CSRF_TOKEN'] = $controller->getPendingAccount()['_csrf'];
            $linked = $controller->postExistingAccount([
                'uid' => 'link-owner@example.com',
                'password' => 'secret',
            ]);

            $this->assertSame('linked', $linked['status']);
            $this->assertSame($owner['id'], $linked['user']['id']);
            $this->assertSame(2, $db->count('user_credentials', []));
            $credential = $auth->get_credential('test', 'link-subject');
            $this->assertSame($owner['id'], $credential['user_id']);
            $this->assertNotEmpty($credential['verified_at']);
            $this->assertSame(['name' => 'OAuth Link Profile'], $credential['profile']);
            $this->assertTrue($auth->check());
        } finally {
            $_SERVER = $originalServer;
        }
    }

    public function testExplicitOAuthLinkRollsBackUpdateAndCanRetry(): void
    {
        [$db, $auth] = $this->oauthAtomicLinkFixture();
        $owner = $auth->register('explicit-owner@example.com', 'secret');
        $auth->create_credential($owner['id'], 'test', 'existing-subject', ['before' => 'oauth']);
        $db->update('user_credentials', [
            'token' => hash('sha256', 'pending-verification-secret'),
            'token_expires_at' => '2030-01-01 00:00:00',
        ], ['provider' => 'test', 'uid' => 'existing-subject']);
        $before = $auth->get_credential('test', 'existing-subject');
        $auth->login('explicit-owner@example.com', 'secret');

        $controller = $this->oauthAtomicLinkController($auth);
        \League\OAuth2\Client\Provider\Test::$resourceOwner = new class {
            public function getId(): string { return 'existing-subject'; }
            public function toArray(): array { return ['name' => 'Updated OAuth Profile']; }
        };
        $originalServer = $_SERVER;
        try {
            $_SERVER['REQUEST_METHOD'] = 'POST';
            $_SERVER['CONTENT_TYPE'] = 'application/json';
            $_SERVER['HTTP_X_CSRF_TOKEN'] = $auth->management_csrf_token();
            $controller->postLink('test');

            // The conditional UPDATE succeeds, but an exception immediately
            // afterwards must restore both verification and profile metadata.
            $db->failAfterCredentialUpdate = true;
            try {
                $controller->get('test', ['code' => 'oauth-code', 'state' => 'test-oauth-state']);
                $this->fail('An incomplete OAuth verification was committed');
            } catch (\RuntimeException $exception) {
                $this->assertSame('Simulated post-update OAuth link failure', $exception->getMessage());
            }

            $this->assertSame($before, $auth->get_credential('test', 'existing-subject'));
            $this->assertTrue($auth->check());
            $this->assertSame($owner['id'], $auth->user()['id']);
            $this->assertArrayNotHasKey('test', $_SESSION['oauth2flows']);

            // Retry with a fresh link flow, restoring verification and
            // consuming any outstanding credential token atomically.
            $controller->postLink('test');
            $controller->get('test', ['code' => 'oauth-code', 'state' => 'test-oauth-state']);
            $linked = $auth->get_credential('test', 'existing-subject');
            $this->assertNotEmpty($linked['verified_at']);
            $this->assertNull($linked['token']);
            $this->assertNull($linked['token_expires_at']);
            $this->assertSame(['name' => 'Updated OAuth Profile'], $linked['profile']);
            $this->assertSame($owner['id'], $auth->user()['id']);
            $this->assertSame(2, $db->count('user_credentials', []));
        } finally {
            $_SERVER = $originalServer;
        }
    }

    public function testAtomicOAuthLinkDoesNotClaimAnotherUsersCredential(): void
    {
        [$db, $auth] = $this->oauthAtomicLinkFixture();
        $owner = $auth->register('original-owner@example.com', 'secret');
        $other = $auth->register('other-owner@example.com', 'secret');
        $auth->link_verified_credential($owner['id'], 'test', 'owned-subject', ['source' => 'owner']);
        $before = $auth->get_credential('test', 'owned-subject');

        try {
            $auth->link_verified_credential($other['id'], 'test', 'owned-subject', ['source' => 'other']);
            $this->fail('A verified OAuth identity was reassigned to another user');
        } catch (UserException $exception) {
            $this->assertSame(409, $exception->getCode());
        }

        $this->assertSame($before, $auth->get_credential('test', 'owned-subject'));
        $this->assertSame(3, $db->count('user_credentials', []));

        // Linking the same independently proven identity to its existing
        // owner is safe and does not create a duplicate credential.
        $auth->link_verified_credential($owner['id'], 'test', 'owned-subject', ['source' => 'owner']);
        $this->assertSame(3, $db->count('user_credentials', []));
        $this->assertSame($owner['id'], $auth->get_credential('test', 'owned-subject')['user_id']);
    }

    /** @return array{DBAuthAtomicLinkFailureDB,DBAuth} */
    private function oauthAtomicLinkFixture(): array
    {
        require_once __DIR__ . '/OAuthTestProvider.php';
        \League\OAuth2\Client\Provider\Test::$state = 'test-oauth-state';

        $db = new DBAuthAtomicLinkFailureDB('sqlite::memory:');
        $db->query(
            'CREATE TABLE user (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                uuid TEXT NOT NULL UNIQUE,
                name TEXT,
                image TEXT,
                created TEXT,
                password TEXT,
                token TEXT,
                token_expires_at TEXT,
                disabled_at TEXT
            )'
        )->exec();
        $db->query(
            'CREATE TABLE user_credentials (
                uid TEXT NOT NULL,
                provider TEXT NOT NULL,
                user_id INTEGER NOT NULL,
                profile TEXT,
                token TEXT,
                token_expires_at TEXT,
                verified_at TEXT,
                last_login TEXT,
                created TEXT,
                PRIMARY KEY(uid, provider)
            )'
        )->exec();

        return [$db, new DBAuth($db, [
            'token' => 'token',
            'disabled_at' => 'disabled_at',
            'roles_table' => null,
            'user_roles_table' => null,
        ])];
    }

    private function oauthAtomicLinkController(DBAuth $auth): \Objectiveweb\Auth\Controller\OAuthController
    {
        return new class($auth, [
            'test' => [
                'clientId' => 'test-client',
                'clientSecret' => 'test-secret',
                'redirectUri' => 'https://example.test/oauth/test',
            ],
        ]) extends \Objectiveweb\Auth\Controller\OAuthController {
            protected function redirect(string $location): void
            {
                // OAuth callbacks must not exit PHPUnit.
            }
        };
    }

}
