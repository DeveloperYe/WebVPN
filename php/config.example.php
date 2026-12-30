<?php
// Copy to config.php, then replace the password line with the output of:
//   php tools/hash-password.php 'your password'
return [
    'password' => 'pbkdf2_sha256$310000$REPLACE_SALT_BASE64$REPLACE_HASH_BASE64',
    'base_host' => 'page.yhl.kdns.fr',
];
