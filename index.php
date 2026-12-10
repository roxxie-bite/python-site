<?php
declare(strict_types=1);

$config = require __DIR__ . '/config.php';

session_start([
    'cookie_httponly' => true,
    'cookie_samesite' => 'Strict',
]);

$storage = $config['storage_dir'];
if (!is_dir($storage)) {
    mkdir($storage, 0750, true);
}
// Запрещаем прямой доступ к папке на Apache
if (!is_file($storage . '/.htaccess')) {
    file_put_contents($storage . '/.htaccess', "Require all denied\n");
}

// ================= ХЕЛПЕРЫ =================
function h(string $s): string
{
    return htmlspecialchars($s, ENT_QUOTES, 'UTF-8');
}

function base_url(array $config): string
{
    if (!empty($config['base_url'])) {
        return $config['base_url'];
    }
    $https = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off')
        || (($_SERVER['HTTP_X_FORWARDED_PROTO'] ?? '') === 'https');
    $scheme = $https ? 'https' : 'http';
    $host = $_SERVER['HTTP_HOST'] ?? 'localhost';
    $path = strtok($_SERVER['REQUEST_URI'] ?? '/index.php', '?');
    return $scheme . '://' . $host . $path;
}

function format_size(int $bytes): string
{
    $units = ['Б', 'КБ', 'МБ', 'ГБ'];
    $i = 0;
    $size = (float)$bytes;
    while ($size >= 1024 && $i < count($units) - 1) {
        $size /= 1024;
        $i++;
    }
    return round($size, 1) . ' ' . $units[$i];
}

function clean_filename(string $name): string
{
    $name = basename(str_replace('\\', '/', $name));
    $name = preg_replace('/[\x00-\x1F\x7F]/u', '', $name) ?? 'file';
    $name = trim($name);
    if ($name === '' || $name === '.' || $name === '..') {
        $name = 'file';
    }
    return mb_substr($name, 0, 200);
}

// ================= ЗАЩИТА ОТ ПОДБОРА КОДА =================
function attempts_path(array $config): string
{
    return $config['storage_dir'] . '/attempts.json';
}

function load_attempts(array $config): array
{
    $f = attempts_path($config);
    if (!is_file($f)) {
        return [];
    }
    $data = json_decode((string)file_get_contents($f), true);
    return is_array($data) ? $data : [];
}

function client_key(): string
{
    return hash('sha256', $_SERVER['REMOTE_ADDR'] ?? 'unknown');
}

function is_locked(array $config): bool
{
    $now = time();
    $list = load_attempts($config)[client_key()] ?? [];
    $recent = array_filter($list, fn($t) => $t > $now - $config['attempt_window']);
    return count($recent) >= $config['max_attempts'];
}

function register_fail(array $config): void
{
    $now = time();
    $all = load_attempts($config);
    foreach ($all as $k => $list) {
        $all[$k] = array_values(array_filter($list, fn($t) => $t > $now - $config['attempt_window']));
        if (!$all[$k]) {
            unset($all[$k]);
        }
    }
    $all[client_key()][] = $now;
    file_put_contents(attempts_path($config), json_encode($all), LOCK_EX);
}

// ================= ОТДАЧА ФАЙЛА: index.php?f=ID =================
if (isset($_GET['f'])) {
    $id = (string)$_GET['f'];
    if (!preg_match('/^[a-f0-9]{16}$/', $id)) {
        http_response_code(400);
        exit('Неверная ссылка');
    }

    $filePath = $storage . '/' . $id . '.bin';
    $metaPath = $storage . '/' . $id . '.json';
    if (!is_file($filePath) || !is_file($metaPath)) {
        http_response_code(404);
        exit('Файл не найден');
    }

    $meta = json_decode((string)file_get_contents($metaPath), true) ?: [];
    $name = $meta['name'] ?? 'file';
    $mime = $meta['mime'] ?? 'application/octet-stream';

    // Эти типы безопасно открывать прямо в браузере, всё остальное скачивается
    $inlineTypes = [
        'image/jpeg', 'image/png', 'image/gif', 'image/webp',
        'application/pdf', 'text/plain',
        'video/mp4', 'video/webm',
        'audio/mpeg', 'audio/ogg', 'audio/wav', 'audio/x-wav',
    ];
    $inline = in_array($mime, $inlineTypes, true);

    $asciiName = preg_replace('/[^A-Za-z0-9._-]/', '_', $name);
    $disposition = $inline ? 'inline' : 'attachment';

    while (ob_get_level()) {
        ob_end_clean();
    }

    header('Content-Type: ' . ($inline ? $mime : 'application/octet-stream'));
    header("Content-Disposition: {$disposition}; filename=\"{$asciiName}\"; filename*=UTF-8''" . rawurlencode($name));
    header('Content-Length: ' . filesize($filePath));
    header('X-Content-Type-Options: nosniff');
    header('Content-Security-Policy: sandbox');
    header('Cache-Control: public, max-age=86400');
    readfile($filePath);
    exit;
}

// ================= ВЫХОД =================
if (isset($_GET['logout']) && hash_equals($_SESSION['csrf'] ?? '', (string)$_GET['logout'])) {
    $_SESSION = [];
    session_destroy();
    header('Location: ' . strtok($_SERVER['REQUEST_URI'], '?'));
    exit;
}

if (empty($_SESSION['csrf'])) {
    $_SESSION['csrf'] = bin2hex(random_bytes(16));
}

// ================= ЗАГРУЗКА =================
$isApi = isset($_GET['api']);
$errors = [];
$uploaded = [];

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $contentLength = (int)($_SERVER['CONTENT_LENGTH'] ?? 0);

    if ($contentLength > 0 && empty($_POST) && empty($_FILES)) {
        $errors[] = 'Файл слишком большой для сервера (увеличь post_max_size и upload_max_filesize в php.ini).';
    } elseif (!$isApi && !hash_equals($_SESSION['csrf'], (string)($_POST['csrf'] ?? ''))) {
        $errors[] = 'Сессия устарела, обнови страницу.';
    } elseif (is_locked($config)) {
        $errors[] = 'Слишком много неверных попыток. Подожди 15 минут.';
    } else {
        $authed = !$isApi && !empty($_SESSION['authed']);

        if (!$authed) {
            $code = (string)($_POST['code'] ?? '');
            if ($code !== '' && password_verify($code, $config['upload_code_hash'])) {
                $authed = true;
                if (!$isApi) {
                    session_regenerate_id(true);
                    $_SESSION['authed'] = true;
                }
            } else {
                register_fail($config);
                usleep(500000);
                $errors[] = 'Неверный код доступа.';
            }
        }

        if ($authed) {
            // Приводим $_FILES к единому списку (поддержка files[] и file)
            $files = [];
            if (isset($_FILES['files']) && is_array($_FILES['files']['name'])) {
                foreach ($_FILES['files']['name'] as $i => $n) {
                    $files[] = [
                        'name'     => $n,
                        'tmp_name' => $_FILES['files']['tmp_name'][$i],
                        'error'    => $_FILES['files']['error'][$i],
                        'size'     => $_FILES['files']['size'][$i],
                    ];
                }
            }
            if (isset($_FILES['file']) && !is_array($_FILES['file']['name'])) {
                $files[] = $_FILES['file'];
            }

            if (!$files || ($files[0]['error'] ?? 0) === UPLOAD_ERR_NO_FILE) {
                $errors[] = 'Файл не выбран.';
            }

            $finfo = new finfo(FILEINFO_MIME_TYPE);

            foreach ($files as $file) {
                if ($file['error'] === UPLOAD_ERR_NO_FILE) {
                    continue;
                }

                $name = clean_filename((string)$file['name']);

                if ($file['error'] !== UPLOAD_ERR_OK) {
                    $errors[] = "{$name}: ошибка загрузки (код {$file['error']}).";
                    continue;
                }
                if ($file['size'] > $config['max_file_size']) {
                    $errors[] = "{$name}: превышен лимит " . format_size($config['max_file_size']) . '.';
                    continue;
                }

                $ext = strtolower(pathinfo($name, PATHINFO_EXTENSION));
                if (in_array($ext, $config['blocked_ext'], true) || str_starts_with($name, '.')) {
                    $errors[] = "{$name}: такой тип файла запрещён.";
                    continue;
                }
                if (!is_uploaded_file($file['tmp_name'])) {
                    $errors[] = "{$name}: подозрительный файл.";
                    continue;
                }

                $id = bin2hex(random_bytes(8));
                $dest = $storage . '/' . $id . '.bin';

                if (!move_uploaded_file($file['tmp_name'], $dest)) {
                    $errors[] = "{$name}: не удалось сохранить.";
                    continue;
                }

                $meta = [
                    'id'          => $id,
                    'name'        => $name,
                    'mime'        => $finfo->file($dest) ?: 'application/octet-stream',
                    'size'        => filesize($dest),
                    'uploaded_at' => time(),
                ];
                file_put_contents($storage . '/' . $id . '.json', json_encode($meta, JSON_UNESCAPED_UNICODE), LOCK_EX);

                $uploaded[] = [
                    'name' => $name,
                    'size' => $meta['size'],
                    'url'  => base_url($config) . '?f=' . $id,
                ];
            }
        }
    }

    if ($isApi) {
        header('Content-Type: application/json; charset=utf-8');
        http_response_code($uploaded ? 200 : 400);
        echo json_encode(
            ['ok' => (bool)$uploaded, 'files' => $uploaded, 'errors' => $errors],
            JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES
        );
        exit;
    }
}

$authed = !empty($_SESSION['authed']);
?>
<!DOCTYPE html>
<html lang="ru">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Файлообменник</title>
<style>
    * { box-sizing: border-box; }
    body {
        margin: 0; min-height: 100vh; display: flex; align-items: center; justify-content: center;
        background: #0f1115; color: #e6e6e6; font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
        padding: 20px;
    }
    .card {
        width: 100%; max-width: 560px; background: #181b22; border: 1px solid #262a33;
        border-radius: 14px; padding: 28px;
    }
    h1 { margin: 0 0 6px; font-size: 22px; }
    .sub { color: #8b93a1; margin: 0 0 22px; font-size: 14px; }
    label { display: block; font-size: 13px; color: #8b93a1; margin: 14px 0 6px; }
    input[type=password] {
        width: 100%; padding: 11px 12px; border-radius: 8px; border: 1px solid #2d323d;
        background: #0f1115; color: #e6e6e6; font-size: 15px;
    }
    .drop {
        border: 2px dashed #2d323d; border-radius: 10px; padding: 26px; text-align: center;
        color: #8b93a1; cursor: pointer; transition: .2s;
    }
    .drop.over { border-color: #5b8cff; background: #1b2233; }
    .drop input { display: none; }
    #chosen { margin-top: 8px; font-size: 13px; color: #c9d1dc; word-break: break-all; }
    button {
        margin-top: 18px; width: 100%; padding: 12px; border: 0; border-radius: 8px;
        background: #5b8cff; color: #fff; font-size: 15px; font-weight: 600; cursor: pointer;
    }
    button:hover { background: #4a7af0; }
    .msg { padding: 10px 12px; border-radius: 8px; margin-bottom: 10px; font-size: 14px; }
    .err { background: #3a1d22; color: #ffb4bd; }
    .ok  { background: #17301f; color: #b5f0c4; }
    .link {
        display: flex; gap: 8px; align-items: center; margin-top: 8px;
    }
    .link input {
        flex: 1; padding: 9px 10px; border-radius: 6px; border: 1px solid #2d323d;
        background: #0f1115; color: #9fc0ff; font-size: 13px;
    }
    .link button { margin: 0; width: auto; padding: 9px 12px; font-size: 13px; }
    .file-name { font-size: 13px; color: #c9d1dc; margin-top: 12px; }
    .footer { margin-top: 18px; font-size: 12px; color: #5f6673; text-align: center; }
    .footer a { color: #8b93a1; }
</style>
</head>
<body>
<div class="card">
    <h1>📁 Файлообменник</h1>
    <p class="sub">Загрузи файл и получи прямую ссылку. Максимум <?= h(format_size($config['max_file_size'])) ?> на файл.</p>

    <?php foreach ($errors as $e): ?>
        <div class="msg err"><?= h($e) ?></div>
    <?php endforeach; ?>

    <?php if ($uploaded): ?>
        <div class="msg ok">Готово! Загружено файлов: <?= count($uploaded) ?></div>
        <?php foreach ($uploaded as $u): ?>
            <div class="file-name"><?= h($u['name']) ?> · <?= h(format_size((int)$u['size'])) ?></div>
            <div class="link">
                <input type="text" value="<?= h($u['url']) ?>" readonly onclick="this.select()">
                <button type="button" onclick="copyLink(this)">Копировать</button>
            </div>
        <?php endforeach; ?>
        <br>
    <?php endif; ?>

    <form method="post" enctype="multipart/form-data">
        <input type="hidden" name="csrf" value="<?= h($_SESSION['csrf']) ?>">

        <?php if (!$authed): ?>
            <label for="code">Код доступа</label>
            <input type="password" id="code" name="code" required autocomplete="current-password">
        <?php endif; ?>

        <label>Файлы</label>
        <div class="drop" id="drop">
            <input type="file" name="files[]" id="fileInput" multiple required>
            Перетащи файлы сюда или <u>нажми для выбора</u>
            <div id="chosen"></div>
        </div>

        <button type="submit">Загрузить</button>
    </form>

    <?php if ($authed): ?>
        <div class="footer">
            Код принят для этой сессии · <a href="?logout=<?= h($_SESSION['csrf']) ?>">Выйти</a>
        </div>
    <?php endif; ?>
</div>

<script>
const drop = document.getElementById('drop');
const input = document.getElementById('fileInput');
const chosen = document.getElementById('chosen');

drop.addEventListener('click', () => input.click());
input.addEventListener('change', showChosen);

['dragenter', 'dragover'].forEach(ev =>
    drop.addEventListener(ev, e => { e.preventDefault(); drop.classList.add('over'); })
);
['dragleave', 'drop'].forEach(ev =>
    drop.addEventListener(ev, e => { e.preventDefault(); drop.classList.remove('over'); })
);
drop.addEventListener('drop', e => {
    input.files = e.dataTransfer.files;
    showChosen();
});

function showChosen() {
    chosen.textContent = Array.from(input.files).map(f => f.name).join(', ');
}

function copyLink(btn) {
    const field = btn.previousElementSibling;
    navigator.clipboard.writeText(field.value).then(() => {
        btn.textContent = 'Скопировано';
        setTimeout(() => btn.textContent = 'Копировать', 1500);
    });
}
</script>
</body>
</html>