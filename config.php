<?php
return [
    // Хэш кода доступа (сам код здесь не хранится).
    'upload_code_hash' => '$2y$12$wdofjPdWvgBZx7RKL2wICemMwOUlPKmRSrNJ/cmVlwljDQudWGVE2',

    // Куда сохранять файлы
    'storage_dir' => __DIR__ . '/storage',

    // Максимальный размер одного файла (100 МБ)
    'max_file_size' => 100 * 1024 * 1024,

    // Полный адрес index.php, например 'https://lynther.sytes.net/files/index.php'.
    // Если пусто, адрес определяется автоматически.
    'base_url' => '',

    // Расширения, которые нельзя загрузить (защита от загрузки скриптов)
    'blocked_ext' => [
        'php', 'php3', 'php4', 'php5', 'php7', 'php8', 'phtml', 'phar', 'pht', 'phps',
        'htaccess', 'htpasswd', 'cgi', 'pl', 'asp', 'aspx', 'jsp', 'shtml',
    ],

    // Защита от подбора кода: не больше 10 неверных попыток за 15 минут с одного IP
    'max_attempts'   => 10,
    'attempt_window' => 900,
];