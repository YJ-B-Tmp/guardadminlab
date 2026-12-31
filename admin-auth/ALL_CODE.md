# SIA01 Lab 2: all code, one file per block
Folder layout: put every file in one project folder. `run.php` and `schema.sqlite.sql` go in a `tests` subfolder.

## 1. `schema.sql`

```sql
CREATE TABLE IF NOT EXISTS admins (
    id INT UNSIGNED NOT NULL AUTO_INCREMENT,
    email VARCHAR(255) NOT NULL,
    password_hash VARCHAR(255) NOT NULL,
    created_at DATETIME NOT NULL,
    last_login_at DATETIME NULL,
    PRIMARY KEY (id),
    UNIQUE KEY uq_admins_email (email)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS password_resets (
    id INT UNSIGNED NOT NULL AUTO_INCREMENT,
    admin_id INT UNSIGNED NOT NULL,
    token_hash CHAR(64) NOT NULL,
    expires_at DATETIME NOT NULL,
    used_at DATETIME NULL,
    created_at DATETIME NOT NULL,
    PRIMARY KEY (id),
    UNIQUE KEY uq_password_resets_token (token_hash),
    KEY idx_password_resets_admin (admin_id),
    CONSTRAINT fk_password_resets_admin FOREIGN KEY (admin_id) REFERENCES admins (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS audit_log (
    id INT UNSIGNED NOT NULL AUTO_INCREMENT,
    event VARCHAR(64) NOT NULL,
    actor VARCHAR(255) NULL,
    ip VARCHAR(45) NULL,
    created_at DATETIME NOT NULL,
    detail VARCHAR(255) NULL,
    PRIMARY KEY (id),
    KEY idx_audit_created (created_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
```

## 2. `db.php`

```php
<?php
declare(strict_types=1);

/**
 * Open the MySQL database with PDO, enable error mode, and apply the schema.
 * Connection settings come from environment variables with local defaults.
 */
function open_database(): PDO
{
    $host = getenv('DB_HOST') ?: '127.0.0.1';
    $port = getenv('DB_PORT') ?: '3306';
    $name = getenv('DB_NAME') ?: 'sia01_admin';
    $user = getenv('DB_USER') ?: 'root';
    $pass = getenv('DB_PASS') ?: '';

    $pdo = new PDO(
        "mysql:host={$host};port={$port};dbname={$name};charset=utf8mb4",
        $user,
        $pass
    );
    $pdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
    $pdo->setAttribute(PDO::ATTR_DEFAULT_FETCH_MODE, PDO::FETCH_ASSOC);
    $pdo->exec((string) file_get_contents(__DIR__ . '/schema.sql'));
    return $pdo;
}

$pdo = open_database();
```

## 3. `helpers.php`

```php
<?php
declare(strict_types=1);

const ALLOWED_DOMAIN = 'university.example';
const RESET_TTL_MINUTES = 30;

function start_session(): void
{
    if (session_status() === PHP_SESSION_ACTIVE) {
        return;
    }
    session_set_cookie_params([
        'httponly' => true,
        'samesite' => 'Lax',
        'secure' => !empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off',
    ]);
    session_start();
}

function h(?string $value): string
{
    return htmlspecialchars((string) $value, ENT_QUOTES, 'UTF-8');
}

function csrf_token(): string
{
    if (empty($_SESSION['csrf'])) {
        $_SESSION['csrf'] = bin2hex(random_bytes(32));
    }
    return $_SESSION['csrf'];
}

function csrf_field(): string
{
    return '<input type="hidden" name="csrf" value="' . h(csrf_token()) . '">';
}

function verify_csrf(): void
{
    $sent = (string) ($_POST['csrf'] ?? '');
    if ($sent === '' || !hash_equals(csrf_token(), $sent)) {
        http_response_code(419);
        exit('Request rejected: invalid or missing security token. Go back and reload the form.');
    }
}

function redirect(string $path): never
{
    header('Location: ' . $path);
    exit;
}

function flash(string $key, string $message): void
{
    $_SESSION['flash'][$key] = $message;
}

function flash_get(string $key): ?string
{
    $message = $_SESSION['flash'][$key] ?? null;
    unset($_SESSION['flash'][$key]);
    return $message;
}

function current_admin(): ?array
{
    return $_SESSION['admin'] ?? null;
}

function require_admin(): array
{
    $admin = current_admin();
    if ($admin === null) {
        flash('error', 'Please log in to open the admin page.');
        redirect('login.php');
    }
    return $admin;
}

function client_ip(): string
{
    return (string) ($_SERVER['REMOTE_ADDR'] ?? 'local');
}

function audit(PDO $pdo, string $event, ?string $actor = null, string $detail = ''): void
{
    $stmt = $pdo->prepare(
        'INSERT INTO audit_log (event, actor, ip, created_at, detail) VALUES (?, ?, ?, ?, ?)'
    );
    $stmt->execute([$event, $actor, client_ip(), gmdate('Y-m-d H:i:s'), $detail]);
}

function password_problem(string $password): ?string
{
    if (strlen($password) < 12) {
        return 'Use at least 12 characters.';
    }
    if (!preg_match('/[A-Za-z]/', $password) || !preg_match('/\d/', $password)) {
        return 'Include at least one letter and one digit.';
    }
    return null;
}

function normalise_email(string $email): string
{
    return strtolower(trim($email));
}

function email_problem(string $email): ?string
{
    if (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
        return 'Enter a valid email address.';
    }
    if (!str_ends_with($email, '@' . ALLOWED_DOMAIN)) {
        return 'Use a university admin address ending in @' . ALLOWED_DOMAIN . '.';
    }
    return null;
}
```

## 4. `auth.php`

```php
<?php
declare(strict_types=1);

/**
 * Create a new admin account and record the signup event.
 *
 * @throws InvalidArgumentException when the email or password fails validation
 * @throws DomainException when the email is already registered
 */
function create_admin(PDO $pdo, string $email, string $password): int
{
    $email = normalise_email($email);

    if (($problem = email_problem($email)) !== null) {
        throw new InvalidArgumentException($problem);
    }
    if (($problem = password_problem($password)) !== null) {
        throw new InvalidArgumentException($problem);
    }

    try {
        $stmt = $pdo->prepare(
            'INSERT INTO admins (email, password_hash, created_at) VALUES (?, ?, ?)'
        );
        $stmt->execute([
            $email,
            password_hash($password, PASSWORD_DEFAULT),
            gmdate('Y-m-d H:i:s'),
        ]);
    } catch (PDOException $exception) {
        if ($exception->getCode() === '23000') {
            throw new DomainException('That address is already registered. Try logging in or resetting the password.');
        }
        throw $exception;
    }

    $id = (int) $pdo->lastInsertId();
    audit($pdo, 'admin_signup', $email, 'account created');
    return $id;
}

/**
 * Verify credentials, update the last login time and record the result.
 */
function verify_credentials(PDO $pdo, string $email, string $password): ?array
{
    $email = normalise_email($email);

    $stmt = $pdo->prepare('SELECT id, email, password_hash FROM admins WHERE email = ?');
    $stmt->execute([$email]);
    $admin = $stmt->fetch();

    if ($admin === false || !password_verify($password, $admin['password_hash'])) {
        audit($pdo, 'login_failure', $email, 'invalid email or password');
        return null;
    }

    $update = $pdo->prepare('UPDATE admins SET last_login_at = ? WHERE id = ?');
    $update->execute([gmdate('Y-m-d H:i:s'), $admin['id']]);
    audit($pdo, 'login_success', $admin['email'], 'session started');

    return ['id' => (int) $admin['id'], 'email' => $admin['email']];
}

/**
 * Issue a one-time reset token for an existing admin. Returns the raw token,
 * or null when the address is unknown. Only the SHA-256 hash is stored.
 */
function issue_reset_token(PDO $pdo, string $email): ?string
{
    $email = normalise_email($email);

    $stmt = $pdo->prepare('SELECT id, email FROM admins WHERE email = ?');
    $stmt->execute([$email]);
    $admin = $stmt->fetch();
    if ($admin === false) {
        return null;
    }

    $token = bin2hex(random_bytes(32));
    $tokenHash = hash('sha256', $token);
    $now = gmdate('Y-m-d H:i:s');
    $expires = gmdate('Y-m-d H:i:s', time() + RESET_TTL_MINUTES * 60);

    $insert = $pdo->prepare(
        'INSERT INTO password_resets (admin_id, token_hash, expires_at, created_at) VALUES (?, ?, ?, ?)'
    );
    $insert->execute([$admin['id'], $tokenHash, $expires, $now]);
    audit($pdo, 'reset_requested', $admin['email'], 'one-time link generated');

    return $token;
}

/**
 * Consume a valid, unexpired, unused reset token and set a new password.
 *
 * @throws InvalidArgumentException when the new password fails validation
 * @throws DomainException when the token is invalid, expired or already used
 */
function reset_password_with_token(PDO $pdo, string $token, string $newPassword): void
{
    if (($problem = password_problem($newPassword)) !== null) {
        throw new InvalidArgumentException($problem);
    }
    if ($token === '') {
        throw new DomainException('This reset link is invalid or has expired.');
    }

    $tokenHash = hash('sha256', $token);
    $now = gmdate('Y-m-d H:i:s');
    $pdo->beginTransaction();
    try {
        $stmt = $pdo->prepare(
            "SELECT pr.id, pr.admin_id, a.email
             FROM password_resets pr
             JOIN admins a ON a.id = pr.admin_id
             WHERE pr.token_hash = ? AND pr.used_at IS NULL AND pr.expires_at > ?"
        );
        $stmt->execute([$tokenHash, $now]);
        $reset = $stmt->fetch();

        if ($reset === false) {
            $pdo->rollBack();
            throw new DomainException('This reset link is invalid or has expired.');
        }

        $update = $pdo->prepare('UPDATE admins SET password_hash = ? WHERE id = ?');
        $update->execute([password_hash($newPassword, PASSWORD_DEFAULT), $reset['admin_id']]);

        $mark = $pdo->prepare('UPDATE password_resets SET used_at = ? WHERE id = ?');
        $mark->execute([$now, $reset['id']]);

        $pdo->commit();
    } catch (Throwable $exception) {
        if ($pdo->inTransaction()) {
            $pdo->rollBack();
        }
        throw $exception;
    }

    audit($pdo, 'reset_completed', $reset['email'], 'password changed with one-time token');
}
```

## 5. `layout.php`

```php
<?php
declare(strict_types=1);

function page_header(string $title): void
{
    ?>
<!doctype html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title><?= h($title) ?> &middot; University Admin</title>
    <link rel="stylesheet" href="style.css">
</head>
<body>
<header class="bar">
    <a class="brand" href="index.php">University Admin</a>
    <nav>
        <?php if (current_admin() !== null): ?>
            <a href="admin.php">Dashboard</a>
            <form class="inline" method="post" action="logout.php">
                <?= csrf_field() ?>
                <button type="submit" class="link">Log out</button>
            </form>
        <?php else: ?>
            <a href="login.php">Log in</a>
            <a href="signup.php">Sign up</a>
        <?php endif; ?>
    </nav>
</header>
<main>
    <?php foreach (['success', 'error', 'notice'] as $kind): ?>
        <?php if (($message = flash_get($kind)) !== null): ?>
            <p class="flash <?= h($kind) ?>"><?= h($message) ?></p>
        <?php endif; ?>
    <?php endforeach; ?>
<?php
}

function page_footer(): void
{
    ?>
</main>
<footer class="foot">SIA01 teaching fixture &middot; synthetic data only</footer>
</body>
</html>
<?php
}
```

## 6. `bootstrap.php`

```php
<?php
declare(strict_types=1);

require __DIR__ . '/db.php';
require __DIR__ . '/helpers.php';
require __DIR__ . '/auth.php';
require __DIR__ . '/layout.php';

header('X-Content-Type-Options: nosniff');
header('X-Frame-Options: DENY');
header('Referrer-Policy: same-origin');

start_session();
```

## 7. `signup.php`

```php
<?php
declare(strict_types=1);
require __DIR__ . '/bootstrap.php';

if (current_admin() !== null) {
    redirect('admin.php');
}

$errors = [];
$email = '';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    verify_csrf();

    $email = normalise_email((string) ($_POST['email'] ?? ''));
    $password = (string) ($_POST['password'] ?? '');
    $confirm = (string) ($_POST['confirm_password'] ?? '');

    if (!hash_equals($password, $confirm)) {
        $errors[] = 'The passwords do not match.';
    }

    if ($errors === []) {
        try {
            create_admin($pdo, $email, $password);
            flash('success', 'Account created. You can now log in.');
            redirect('login.php');
        } catch (InvalidArgumentException | DomainException $exception) {
            $errors[] = $exception->getMessage();
        }
    }
}

page_header('Sign up');
?>
<h1>Create an admin account</h1>
<p class="muted">Teaching fixture: use a synthetic address ending in <code>@<?= h(ALLOWED_DOMAIN) ?></code>.</p>

<?php if ($errors !== []): ?>
    <div class="flash error"><ul><?php foreach ($errors as $error): ?><li><?= h($error) ?></li><?php endforeach; ?></ul></div>
<?php endif; ?>

<form method="post" action="signup.php" class="card">
    <?= csrf_field() ?>
    <label>Admin email
        <input type="email" name="email" value="<?= h($email) ?>" required autocomplete="username">
    </label>
    <label>Password
        <input type="password" name="password" required minlength="12" autocomplete="new-password">
        <span class="hint">At least 12 characters, including a letter and a digit.</span>
    </label>
    <label>Confirm password
        <input type="password" name="confirm_password" required minlength="12" autocomplete="new-password">
    </label>
    <button type="submit">Create account</button>
</form>
<p class="muted">Already registered? <a href="login.php">Log in</a>.</p>
<?php page_footer(); ?>
```

## 8. `login.php`

```php
<?php
declare(strict_types=1);
require __DIR__ . '/bootstrap.php';

if (current_admin() !== null) {
    redirect('admin.php');
}

$error = null;
$email = '';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    verify_csrf();

    $email = normalise_email((string) ($_POST['email'] ?? ''));
    $password = (string) ($_POST['password'] ?? '');

    $admin = verify_credentials($pdo, $email, $password);
    if ($admin !== null) {
        session_regenerate_id(true);
        $_SESSION['admin'] = $admin;
        redirect('admin.php');
    }

    $error = 'Invalid email or password.';
}

page_header('Log in');
?>
<h1>Admin login</h1>
<?php if ($error !== null): ?>
    <p class="flash error"><?= h($error) ?></p>
<?php endif; ?>

<form method="post" action="login.php" class="card">
    <?= csrf_field() ?>
    <label>Admin email
        <input type="email" name="email" value="<?= h($email) ?>" required autocomplete="username">
    </label>
    <label>Password
        <input type="password" name="password" required autocomplete="current-password">
    </label>
    <button type="submit">Log in</button>
</form>
<p class="muted"><a href="forgot.php">Forgot your password?</a> &middot; <a href="signup.php">Create an account</a></p>
<?php page_footer(); ?>
```

## 9. `forgot.php`

```php
<?php
declare(strict_types=1);
require __DIR__ . '/bootstrap.php';

$message = null;
$localLink = null;
$email = '';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    verify_csrf();

    $email = normalise_email((string) ($_POST['email'] ?? ''));
    $message = 'If an account exists for that address, a password reset link has been generated.';

    $token = issue_reset_token($pdo, $email);

    // TEACHING FIXTURE ONLY: there is no mail server. In production, email
    // the link and never display or log the raw token.
    if ($token !== null) {
        $localLink = 'reset.php?token=' . rawurlencode($token);
    }
}

page_header('Forgot password');
?>
<h1>Reset your password</h1>
<form method="post" action="forgot.php" class="card">
    <?= csrf_field() ?>
    <label>Admin email
        <input type="email" name="email" value="<?= h($email) ?>" required autocomplete="username">
    </label>
    <button type="submit">Generate reset link</button>
</form>

<?php if ($message !== null): ?>
    <p class="flash notice"><?= h($message) ?></p>
<?php endif; ?>
<?php if ($localLink !== null): ?>
    <div class="flash notice">
        <strong>Teaching mode:</strong> no email was sent and the token is not written to the audit log.
        <a href="<?= h($localLink) ?>">Open the local reset link</a>.
    </div>
<?php endif; ?>
<p class="muted"><a href="login.php">Back to login</a></p>
<?php page_footer(); ?>
```

## 10. `reset.php`

```php
<?php
declare(strict_types=1);
require __DIR__ . '/bootstrap.php';

$token = (string) ($_POST['token'] ?? $_GET['token'] ?? '');
$errors = [];

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    verify_csrf();

    $password = (string) ($_POST['password'] ?? '');
    $confirm = (string) ($_POST['confirm_password'] ?? '');

    if (!hash_equals($password, $confirm)) {
        $errors[] = 'The passwords do not match.';
    }

    if ($errors === []) {
        try {
            reset_password_with_token($pdo, $token, $password);
            session_regenerate_id(true);
            unset($_SESSION['admin']);
            flash('success', 'Password updated. Log in with your new password.');
            redirect('login.php');
        } catch (InvalidArgumentException | DomainException $exception) {
            $errors[] = $exception->getMessage();
        }
    }
}

page_header('Reset password');
?>
<h1>Choose a new password</h1>
<?php if ($errors !== []): ?>
    <div class="flash error"><ul><?php foreach ($errors as $error): ?><li><?= h($error) ?></li><?php endforeach; ?></ul></div>
<?php endif; ?>

<?php if ($token !== ''): ?>
    <form method="post" action="reset.php" class="card">
        <?= csrf_field() ?>
        <input type="hidden" name="token" value="<?= h($token) ?>">
        <label>New password
            <input type="password" name="password" required minlength="12" autocomplete="new-password">
            <span class="hint">At least 12 characters, including a letter and a digit.</span>
        </label>
        <label>Confirm new password
            <input type="password" name="confirm_password" required minlength="12" autocomplete="new-password">
        </label>
        <button type="submit">Update password</button>
    </form>
<?php else: ?>
    <p class="flash error">Open the reset link from the forgot-password step.</p>
<?php endif; ?>
<p class="muted"><a href="login.php">Back to login</a></p>
<?php page_footer(); ?>
```

## 11. `admin.php`

```php
<?php
declare(strict_types=1);
require __DIR__ . '/bootstrap.php';

$admin = require_admin();
$logs = $pdo->query('SELECT event, actor, ip, created_at, detail FROM audit_log ORDER BY id DESC LIMIT 20')->fetchAll();
?>
<?php page_header('Admin dashboard'); ?>
<h1>Admin dashboard</h1>
<p>Signed in as <strong><?= h($admin['email']) ?></strong>.</p>

<section class="card">
    <h2>Recent audit events</h2>
    <p class="muted">Times are UTC. The fixture never records passwords or raw reset tokens.</p>
    <table>
        <thead><tr><th>Time</th><th>Event</th><th>Actor</th><th>IP</th><th>Detail</th></tr></thead>
        <tbody>
        <?php foreach ($logs as $log): ?>
            <tr>
                <td><?= h($log['created_at']) ?></td>
                <td><?= h($log['event']) ?></td>
                <td><?= h($log['actor'] ?? '') ?></td>
                <td><?= h($log['ip']) ?></td>
                <td><?= h($log['detail'] ?? '') ?></td>
            </tr>
        <?php endforeach; ?>
        </tbody>
    </table>
</section>
<?php page_footer(); ?>
```

## 12. `logout.php`

```php
<?php
declare(strict_types=1);
require __DIR__ . '/bootstrap.php';

if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    redirect('admin.php');
}
verify_csrf();

$admin = current_admin();
if ($admin !== null) {
    audit($pdo, 'logout', $admin['email'], 'session ended');
}
$_SESSION = [];
if (ini_get('session.use_cookies')) {
    $params = session_get_cookie_params();
    setcookie(session_name(), '', time() - 42000, $params['path'], $params['domain'], $params['secure'], $params['httponly']);
}
session_destroy();
redirect('login.php');
```

## 13. `index.php`

```php
<?php
declare(strict_types=1);
require __DIR__ . '/bootstrap.php';

redirect(current_admin() ? 'admin.php' : 'login.php');
```

## 14. `style.css`

```css
:root { --ink: #172331; --muted: #536273; --line: #d7dee7; --bg: #f3f6f9; --card: #fff; --accent: #165d52; --danger: #8a2c2c; }
* { box-sizing: border-box; }
body { margin: 0; font: 16px/1.5 system-ui, -apple-system, "Segoe UI", sans-serif; color: var(--ink); background: var(--bg); }
.bar { display: flex; align-items: center; justify-content: space-between; gap: 1rem; padding: 0.9rem 1.2rem; background: #172331; color: #fff; }
.bar a { color: #fff; text-decoration: none; margin-left: 0.8rem; }
.bar .brand { font-weight: 700; margin-left: 0; }
.bar form.inline { display: inline; }
button.link { background: none; border: 0; color: #fff; cursor: pointer; font: inherit; padding: 0; }
main { max-width: 900px; margin: 1.5rem auto; padding: 0 1rem; }
h1 { margin-top: 0; }
.card { background: var(--card); border: 1px solid var(--line); border-radius: 8px; padding: 1rem 1.2rem; margin: 1rem 0; }
label { display: block; margin: 0.9rem 0; font-weight: 600; }
input { display: block; width: 100%; padding: 0.55rem 0.65rem; margin-top: 0.3rem; border: 1px solid #9aa9b8; border-radius: 5px; font: inherit; }
button[type="submit"] { background: var(--accent); color: #fff; border: 0; border-radius: 5px; padding: 0.6rem 1rem; font: inherit; cursor: pointer; }
.hint, .muted { color: var(--muted); font-size: 0.92rem; }
.hint { display: block; font-weight: 400; margin-top: 0.25rem; }
.flash { border-radius: 6px; padding: 0.7rem 0.9rem; margin: 0.8rem 0; }
.flash.success { background: #e3f3ea; border: 1px solid #8cc5a6; }
.flash.error { background: #fbe7e7; border: 1px solid #d79a9a; }
.flash.notice { background: #eef3f8; border: 1px solid #b8c8d9; }
.flash ul { margin: 0; padding-left: 1.2rem; }
table { width: 100%; border-collapse: collapse; font-size: 0.9rem; }
th, td { border-bottom: 1px solid var(--line); padding: 0.45rem; text-align: left; vertical-align: top; }
.foot { text-align: center; color: var(--muted); padding: 1rem; font-size: 0.85rem; }
```

## 15. `tests/schema.sqlite.sql`

```sql
CREATE TABLE admins (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    email TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    created_at TEXT NOT NULL,
    last_login_at TEXT NULL
);

CREATE TABLE password_resets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    admin_id INTEGER NOT NULL REFERENCES admins(id) ON DELETE CASCADE,
    token_hash TEXT NOT NULL UNIQUE,
    expires_at TEXT NOT NULL,
    used_at TEXT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event TEXT NOT NULL,
    actor TEXT NULL,
    ip TEXT NULL,
    created_at TEXT NOT NULL,
    detail TEXT NULL
);
```

## 16. `tests/run.php`

```php
<?php
declare(strict_types=1);

/**
 * Dependency-free unit tests for the Lab 2 admin authentication service.
 * Run from the starter directory: php tests/run.php
 * Exit code 0 means every test passed.
 */

require __DIR__ . '/../helpers.php';
require __DIR__ . '/../auth.php';

$passed = 0;
$failed = 0;

function test_db(): PDO
{
    $pdo = new PDO('sqlite::memory:');
    $pdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
    $pdo->setAttribute(PDO::ATTR_DEFAULT_FETCH_MODE, PDO::FETCH_ASSOC);
    $pdo->exec('PRAGMA foreign_keys = ON');
    $pdo->exec(file_get_contents(__DIR__ . '/schema.sqlite.sql'));
    return $pdo;
}

function check(bool $condition, string $message): void
{
    if (!$condition) {
        throw new RuntimeException($message);
    }
}

function same(mixed $expected, mixed $actual, string $message): void
{
    if ($expected !== $actual) {
        throw new RuntimeException($message . ' (expected ' . var_export($expected, true) . ', got ' . var_export($actual, true) . ')');
    }
}

function contains(string $needle, string $haystack, string $message): void
{
    if (!str_contains($haystack, $needle)) {
        throw new RuntimeException($message);
    }
}

function expect_exception(string $class, callable $callable, string $message): void
{
    try {
        $callable();
    } catch (Throwable $exception) {
        if ($exception instanceof $class) {
            return;
        }
        throw new RuntimeException($message . ' (got ' . get_class($exception) . ': ' . $exception->getMessage() . ')');
    }
    throw new RuntimeException($message . ' (nothing was thrown)');
}

function run_test(string $name, callable $test): void
{
    global $passed, $failed;
    try {
        $test();
        $passed++;
        echo "PASS {$name}\n";
    } catch (Throwable $exception) {
        $failed++;
        echo "FAIL {$name}\n       {$exception->getMessage()}\n";
    }
}

run_test('email validation accepts the synthetic university domain', function (): void {
    same(null, email_problem('admin@university.example'), 'valid email should pass');
    check(email_problem('admin@other.example') !== null, 'wrong domain should be rejected');
    check(email_problem('not-an-email') !== null, 'malformed email should be rejected');
});

run_test('password policy requires 12 characters and a letter plus a digit', function (): void {
    check(password_problem('short1') !== null, 'short password should be rejected');
    check(password_problem('alllettersandmore') !== null, 'password without a digit should be rejected');
    check(password_problem('1234567890123') !== null, 'password without a letter should be rejected');
    same(null, password_problem('StrongPass123!'), 'strong password should pass');
});

run_test('email normalisation trims and lowercases', function (): void {
    same('admin@university.example', normalise_email(' Admin@University.Example '), 'email should be normalised');
});

run_test('signup stores a password hash and an audit event', function (): void {
    $pdo = test_db();
    $id = create_admin($pdo, 'admin@university.example', 'StrongPass123!');
    check($id > 0, 'admin id should be positive');

    $admin = $pdo->query('SELECT * FROM admins')->fetch();
    same('admin@university.example', $admin['email'], 'stored email should be normalised');
    check($admin['password_hash'] !== 'StrongPass123!', 'password must not be stored as plaintext');
    check(password_verify('StrongPass123!', $admin['password_hash']), 'stored hash should verify the password');

    $event = $pdo->query("SELECT event FROM audit_log WHERE event = 'admin_signup'")->fetch();
    check($event !== false, 'signup audit event should exist');
});

run_test('duplicate signup is rejected and keeps one admin', function (): void {
    $pdo = test_db();
    create_admin($pdo, 'admin@university.example', 'StrongPass123!');
    expect_exception(DomainException::class, function () use ($pdo): void {
        create_admin($pdo, 'ADMIN@university.example', 'AnotherPass456!');
    }, 'duplicate email should throw DomainException');
    same(1, (int) $pdo->query('SELECT COUNT(*) FROM admins')->fetchColumn(), 'only one admin should exist');
});

run_test('invalid signup does not create an admin', function (): void {
    $pdo = test_db();
    expect_exception(InvalidArgumentException::class, function () use ($pdo): void {
        create_admin($pdo, 'admin@other.example', 'StrongPass123!');
    }, 'wrong domain should throw InvalidArgumentException');
    expect_exception(InvalidArgumentException::class, function () use ($pdo): void {
        create_admin($pdo, 'admin@university.example', 'weak');
    }, 'weak password should throw InvalidArgumentException');
    same(0, (int) $pdo->query('SELECT COUNT(*) FROM admins')->fetchColumn(), 'no admin should exist');
});

run_test('valid login returns the admin and records success', function (): void {
    $pdo = test_db();
    $id = create_admin($pdo, 'admin@university.example', 'StrongPass123!');
    $admin = verify_credentials($pdo, 'admin@university.example', 'StrongPass123!');
    check($admin !== null, 'login should succeed');
    same($id, $admin['id'], 'returned admin id should match');
    same('admin@university.example', $admin['email'], 'returned email should match');

    $row = $pdo->query('SELECT last_login_at FROM admins WHERE id = ' . $id)->fetch();
    check($row['last_login_at'] !== null, 'last_login_at should be recorded');
    same(1, (int) $pdo->query("SELECT COUNT(*) FROM audit_log WHERE event = 'login_success'")->fetchColumn(), 'one login success event expected');
});

run_test('wrong password and unknown email behave the same', function (): void {
    $pdo = test_db();
    create_admin($pdo, 'admin@university.example', 'StrongPass123!');
    same(null, verify_credentials($pdo, 'admin@university.example', 'WrongPass123!'), 'wrong password should fail');
    same(null, verify_credentials($pdo, 'nobody@university.example', 'StrongPass123!'), 'unknown email should fail');
    same(2, (int) $pdo->query("SELECT COUNT(*) FROM audit_log WHERE event = 'login_failure'")->fetchColumn(), 'two failure events expected');
});

run_test('reset token is stored as a hash with an expiry', function (): void {
    $pdo = test_db();
    create_admin($pdo, 'admin@university.example', 'StrongPass123!');
    $token = issue_reset_token($pdo, 'admin@university.example');
    check(is_string($token) && strlen($token) === 64, 'token should be a 64-character hex string');

    $row = $pdo->query('SELECT * FROM password_resets')->fetch();
    check($row !== false, 'reset row should exist');
    same(hash('sha256', $token), $row['token_hash'], 'stored hash should match the token hash');
    check($row['token_hash'] !== $token, 'raw token must not be stored');
    same(null, $row['used_at'], 'new token should be unused');
    check(strtotime($row['expires_at'] . ' UTC') > time() + 60, 'token should expire in the future');
});

run_test('unknown email gets no reset token', function (): void {
    $pdo = test_db();
    same(null, issue_reset_token($pdo, 'nobody@university.example'), 'unknown email should return null');
    same(0, (int) $pdo->query('SELECT COUNT(*) FROM password_resets')->fetchColumn(), 'no reset row should be created');
});

run_test('valid reset changes the password, marks the token used and records an audit event', function (): void {
    $pdo = test_db();
    create_admin($pdo, 'admin@university.example', 'StrongPass123!');
    $token = issue_reset_token($pdo, 'admin@university.example');
    check($token !== null, 'token should be issued');

    reset_password_with_token($pdo, $token, 'NewStrongPass456!');

    check(verify_credentials($pdo, 'admin@university.example', 'NewStrongPass456!') !== null, 'new password should work');
    same(null, verify_credentials($pdo, 'admin@university.example', 'StrongPass123!'), 'old password should fail');
    $row = $pdo->query('SELECT used_at FROM password_resets')->fetch();
    check($row['used_at'] !== null, 'token should be marked used');
    same(1, (int) $pdo->query("SELECT COUNT(*) FROM audit_log WHERE event = 'reset_completed'")->fetchColumn(), 'reset completion should be audited');
});

run_test('a used reset token cannot be reused', function (): void {
    $pdo = test_db();
    create_admin($pdo, 'admin@university.example', 'StrongPass123!');
    $token = issue_reset_token($pdo, 'admin@university.example');
    check($token !== null, 'token should be issued');

    reset_password_with_token($pdo, $token, 'NewStrongPass456!');
    expect_exception(DomainException::class, function () use ($pdo, $token): void {
        reset_password_with_token($pdo, $token, 'AnotherPass789!');
    }, 'reused token should throw DomainException');
    check(verify_credentials($pdo, 'admin@university.example', 'NewStrongPass456!') !== null, 'password should remain the first new password');
});

run_test('a weak new password is rejected and the token stays unused', function (): void {
    $pdo = test_db();
    create_admin($pdo, 'admin@university.example', 'StrongPass123!');
    $token = issue_reset_token($pdo, 'admin@university.example');
    check($token !== null, 'token should be issued');

    expect_exception(InvalidArgumentException::class, function () use ($pdo, $token): void {
        reset_password_with_token($pdo, $token, 'weak');
    }, 'weak password should throw InvalidArgumentException');
    $row = $pdo->query('SELECT used_at FROM password_resets')->fetch();
    same(null, $row['used_at'], 'token should remain unused');
});

run_test('an expired reset token is rejected', function (): void {
    $pdo = test_db();
    create_admin($pdo, 'admin@university.example', 'StrongPass123!');
    $token = issue_reset_token($pdo, 'admin@university.example');
    check($token !== null, 'token should be issued');

    $past = gmdate('Y-m-d H:i:s', time() - 60);
    $stmt = $pdo->prepare('UPDATE password_resets SET expires_at = ?');
    $stmt->execute([$past]);

    expect_exception(DomainException::class, function () use ($pdo, $token): void {
        reset_password_with_token($pdo, $token, 'NewStrongPass456!');
    }, 'expired token should throw DomainException');
});

run_test('a wrong reset token is rejected', function (): void {
    $pdo = test_db();
    create_admin($pdo, 'admin@university.example', 'StrongPass123!');
    expect_exception(DomainException::class, function () use ($pdo): void {
        reset_password_with_token($pdo, str_repeat('0', 64), 'NewStrongPass456!');
    }, 'wrong token should throw DomainException');
});

run_test('audit log never contains passwords or raw reset tokens', function (): void {
    $pdo = test_db();
    create_admin($pdo, 'admin@university.example', 'StrongPass123!');
    verify_credentials($pdo, 'admin@university.example', 'StrongPass123!');
    verify_credentials($pdo, 'admin@university.example', 'WrongPass123!');
    $token = issue_reset_token($pdo, 'admin@university.example');
    check($token !== null, 'token should be issued');
    reset_password_with_token($pdo, $token, 'NewStrongPass456!');

    $rows = $pdo->query('SELECT event, actor, detail FROM audit_log')->fetchAll();
    $log = json_encode($rows, JSON_THROW_ON_ERROR);
    foreach (['StrongPass123!', 'NewStrongPass456!', 'WrongPass123!', $token] as $secret) {
        check(!str_contains($log, $secret), 'audit log must not contain a password or raw token');
    }
});

echo "\n";
if ($failed > 0) {
    echo "{$failed} test(s) failed; {$passed} passed.\n";
    exit(1);
}

echo "All {$passed} tests passed.\n";
exit(0);
```
