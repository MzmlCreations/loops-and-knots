<?php
/* Loops & Knots — product admin portal */
declare(strict_types=1);
$ROOT = dirname(__DIR__, 2);              // public_html
/* stay logged in for 30 days on this device */
$LIFE = 60 * 60 * 24 * 30;
$https = !empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off' || ($_SERVER['HTTP_X_FORWARDED_PROTO'] ?? '') === 'https' || ($_SERVER['SERVER_PORT'] ?? '') == 443;
$SESS = dirname($ROOT) . '/lk_sessions';
if (!is_dir($SESS)) @mkdir($SESS, 0700, true);
if (!is_dir($SESS) || !is_writable($SESS)) {
  $SESS = $ROOT . '/data/sessions';
  if (!is_dir($SESS)) @mkdir($SESS, 0700, true);
  if (!file_exists($SESS . '/.htaccess')) @file_put_contents($SESS . '/.htaccess', "Require all denied\n");
}
if (is_writable($SESS)) session_save_path($SESS);
ini_set('session.gc_maxlifetime', (string)$LIFE);
ini_set('session.use_strict_mode', '1');
$CK = ['lifetime' => $LIFE, 'path' => '/', 'httponly' => true, 'samesite' => 'Lax', 'secure' => $https];
session_name('lkadmin');
session_set_cookie_params($CK);
session_start();
if (!empty($_SESSION['ok'])) setcookie(session_name(), session_id(), ['expires' => time() + $LIFE] + array_diff_key($CK, ['lifetime' => 1]));
$DATA = $ROOT . '/data';
$UPL  = $ROOT . '/uploads';
$FILE = $DATA . '/products.json';
$AUTH = $DATA . '/auth.php';
$SETUP = $DATA . '/setup.php';
$SEED = dirname(__DIR__) . '/products.seed.json';

foreach ([$DATA, $UPL] as $d) if (!is_dir($d)) @mkdir($d, 0755, true);
if (!file_exists($DATA . '/.htaccess')) @file_put_contents($DATA . '/.htaccess', "<FilesMatch \"\\.(php|bak|tmp)$\">\nRequire all denied\n</FilesMatch>\n");
if (!file_exists($UPL . '/.htaccess')) @file_put_contents($UPL . '/.htaccess', "RemoveHandler .php .phtml .php5 .php7 .php8\nRemoveType .php .phtml\n<FilesMatch \"\\.(php|phtml|php\\d|phar|htaccess)$\">\nRequire all denied\n</FilesMatch>\nOptions -Indexes\n");
if (!file_exists($FILE) && file_exists($SEED)) @copy($SEED, $FILE);

function h($s): string { return htmlspecialchars((string)$s, ENT_QUOTES, 'UTF-8'); }
function load(string $f): array { $j = @file_get_contents($f); $a = $j ? json_decode($j, true) : []; return is_array($a) ? $a : []; }
function save(string $f, array $p): bool {
  if (file_exists($f)) @copy($f, dirname($f) . '/products.bak');
  $tmp = $f . '.tmp';
  $ok = file_put_contents($tmp, json_encode(array_values($p), JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES), LOCK_EX);
  return $ok !== false && rename($tmp, $f);
}
function flash(string $m, string $t = 'ok'): void { $_SESSION['flash'] = [$m, $t]; }
function go(string $q = ''): void { header('Location: ./' . $q); exit; }
function csrf(): string { return $_SESSION['csrf'] ??= bin2hex(random_bytes(16)); }
function check_csrf(): void { if (!hash_equals($_SESSION['csrf'] ?? '', $_POST['csrf'] ?? '')) { http_response_code(400); exit('Session expired. Go back and try again.'); } }

$hash = file_exists($AUTH) ? (include $AUTH) : null;
$authed = !empty($_SESSION['ok']) && $hash;
$action = $_POST['a'] ?? $_GET['a'] ?? '';

/* ---------- first-time setup ---------- */
if (!$hash) {
  $token = file_exists($SETUP) ? (string)(include $SETUP) : '';
  $given = $_POST['t'] ?? $_GET['t'] ?? '';
  $err = '';
  if ($_SERVER['REQUEST_METHOD'] === 'POST' && $token && hash_equals($token, $given)) {
    $p1 = $_POST['p1'] ?? ''; $p2 = $_POST['p2'] ?? '';
    if (strlen($p1) < 8) $err = 'Use at least 8 characters.';
    elseif ($p1 !== $p2) $err = 'The two passwords do not match.';
    else {
      file_put_contents($AUTH, "<?php return " . var_export(password_hash($p1, PASSWORD_DEFAULT), true) . ";\n", LOCK_EX);
      @unlink($SETUP);
      session_regenerate_id(true); $_SESSION['ok'] = 1;
      flash('Password created. Welcome to your shop portal!'); go();
    }
  }
  page_head('Set up');
  echo '<main class="auth"><div class="box"><img src="../logo-mark.png" alt=""><h1>Set up your portal</h1>';
  if (!$token || !hash_equals($token, $given)) {
    echo '<p class="mute">This setup link is not valid or was already used.</p>';
  } else {
    if ($err) echo '<p class="err">' . h($err) . '</p>';
    echo '<p class="mute">Create the password you will use to manage your products.</p><form method="post"><input type="hidden" name="t" value="' . h($given) . '"><label>New password<input type="password" name="p1" minlength="8" required autocomplete="new-password"></label><label>Repeat password<input type="password" name="p2" minlength="8" required autocomplete="new-password"></label><button class="btn">Create password</button></form>';
  }
  echo '</div></main>'; page_foot(); exit;
}

/* ---------- login / logout ---------- */
if ($action === 'logout') { $_SESSION = []; session_destroy(); setcookie('lkadmin', '', ['expires' => time() - 3600] + array_diff_key($CK, ['lifetime' => 1])); go(); }
if (!$authed) {
  $err = '';
  if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $_SESSION['tries'] = ($_SESSION['tries'] ?? 0) + 1;
    if ($_SESSION['tries'] > 8) { sleep(3); }
    if (password_verify($_POST['p'] ?? '', $hash)) { session_regenerate_id(true); $_SESSION['ok'] = 1; $_SESSION['tries'] = 0; go(); }
    $err = 'Wrong password.'; usleep(600000);
  }
  page_head('Log in');
  echo '<main class="auth"><div class="box"><img src="../logo-mark.png" alt=""><h1>Loops & Knots</h1><p class="mute">Shop portal</p>';
  if ($err) echo '<p class="err">' . h($err) . '</p>';
  echo '<form method="post"><label>Password<input type="password" name="p" required autofocus autocomplete="current-password"></label><button class="btn">Log in</button></form></div></main>';
  page_foot(); exit;
}

/* ---------- actions ---------- */
$P = load($FILE);
$idx = fn(string $id) => array_search($id, array_column($P, 'id'), true);

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
  check_csrf();
  if ($action === 'save') {
    $id = $_POST['id'] ?? '';
    $i = $id !== '' ? $idx($id) : false;
    $item = $i !== false ? $P[$i] : ['id' => 'p' . base_convert((string)time(), 10, 36) . bin2hex(random_bytes(2))];
    $name = trim($_POST['n'] ?? ''); $price = (int)preg_replace('/\D/', '', $_POST['p'] ?? '');
    $cat = trim($_POST['cat'] ?? '');
    if ($name === '' || $price <= 0 || $cat === '') { flash('Please fill in the name, price and category.', 'err'); go($i !== false ? '?a=edit&id=' . urlencode($id) : '?a=new'); }
    $item['n'] = mb_substr($name, 0, 80); $item['p'] = $price; $item['cat'] = mb_substr($cat, 0, 30);
    $item['d'] = mb_substr(trim($_POST['d'] ?? ''), 0, 400);
    $b = trim($_POST['b'] ?? ''); if ($b === '') unset($item['b']); else $item['b'] = mb_substr($b, 0, 20);
    if (!empty($_POST['hide'])) $item['h'] = 1; else unset($item['h']);
    $item['c'] = $item['c'] ?? '#c76b7e';
    if (!empty($_FILES['img']['tmp_name']) && is_uploaded_file($_FILES['img']['tmp_name'])) {
      $img = store_image($_FILES['img'], $UPL);
      if (!$img) { flash('That photo could not be used. Please upload a JPG, PNG or WEBP under 8 MB.', 'err'); go($i !== false ? '?a=edit&id=' . urlencode($id) : '?a=new'); }
      $old = $item['img'] ?? '';
      if (str_starts_with($old, 'uploads/')) @unlink($ROOT . '/' . $old);
      $item['img'] = $img; unset($item['a'], $item['k']);
    }
    if (empty($item['img']) && empty($item['a'])) { flash('Please add a photo for a new product.', 'err'); go('?a=new'); }
    if ($i !== false) $P[$i] = $item; else array_unshift($P, $item);
    save($FILE, $P) ? flash($i !== false ? 'Saved changes to “' . $item['n'] . '”.' : '“' . $item['n'] . '” added to the shop.') : flash('Could not save. Check folder permissions.', 'err');
    go();
  }
  if ($action === 'delete') {
    $i = $idx($_POST['id'] ?? '');
    if ($i !== false) { $n = $P[$i]['n']; $img = $P[$i]['img'] ?? ''; array_splice($P, $i, 1); save($FILE, $P); if (str_starts_with($img, 'uploads/')) @unlink($ROOT . '/' . $img); flash('“' . $n . '” deleted.'); }
    go();
  }
  if ($action === 'move') {
    $i = $idx($_POST['id'] ?? ''); $j = $i === false ? false : $i + ((int)($_POST['dir'] ?? 0));
    if ($i !== false && $j >= 0 && $j < count($P)) { [$P[$i], $P[$j]] = [$P[$j], $P[$i]]; save($FILE, $P); }
    go('#' . urlencode($_POST['id'] ?? ''));
  }
  if ($action === 'toggle') {
    $i = $idx($_POST['id'] ?? '');
    if ($i !== false) { if (!empty($P[$i]['h'])) unset($P[$i]['h']); else $P[$i]['h'] = 1; save($FILE, $P); flash(empty($P[$i]['h']) ? '“' . $P[$i]['n'] . '” is visible in the shop.' : '“' . $P[$i]['n'] . '” is hidden from the shop.'); }
    go('#' . urlencode($_POST['id'] ?? ''));
  }
  if ($action === 'pass') {
    $p1 = $_POST['p1'] ?? '';
    if (!password_verify($_POST['p0'] ?? '', $hash)) flash('Your current password is not correct.', 'err');
    elseif (strlen($p1) < 8 || $p1 !== ($_POST['p2'] ?? '')) flash('New passwords must match and be at least 8 characters.', 'err');
    else { file_put_contents($AUTH, "<?php return " . var_export(password_hash($p1, PASSWORD_DEFAULT), true) . ";\n", LOCK_EX); flash('Password changed.'); }
    go('?a=settings');
  }
}

function store_image(array $f, string $dir): ?string {
  if ($f['error'] !== UPLOAD_ERR_OK || $f['size'] > 8 * 1024 * 1024) return null;
  $info = @getimagesize($f['tmp_name']);
  $types = [IMAGETYPE_JPEG => 'jpg', IMAGETYPE_PNG => 'png', IMAGETYPE_WEBP => 'webp'];
  if (!$info || !isset($types[$info[2]])) return null;
  $name = date('Ymd') . '-' . bin2hex(random_bytes(5));
  if (function_exists('imagecreatetruecolor')) {
    $src = match ($info[2]) { IMAGETYPE_JPEG => @imagecreatefromjpeg($f['tmp_name']), IMAGETYPE_PNG => @imagecreatefrompng($f['tmp_name']), IMAGETYPE_WEBP => @imagecreatefromwebp($f['tmp_name']) };
    if ($src) {
      if ($info[2] === IMAGETYPE_JPEG && function_exists('exif_read_data')) {
        $o = (@exif_read_data($f['tmp_name'])['Orientation'] ?? 1);
        if ($o == 3) $src = imagerotate($src, 180, 0); elseif ($o == 6) $src = imagerotate($src, -90, 0); elseif ($o == 8) $src = imagerotate($src, 90, 0);
      }
      $w = imagesx($src); $hh = imagesy($src); $s = min(1, 1000 / max($w, $hh));
      $dst = imagecreatetruecolor((int)round($w * $s), (int)round($hh * $s));
      imagefill($dst, 0, 0, imagecolorallocate($dst, 255, 255, 255));
      imagecopyresampled($dst, $src, 0, 0, 0, 0, imagesx($dst), imagesy($dst), $w, $hh);
      if (imagejpeg($dst, "$dir/$name.jpg", 84)) return "uploads/$name.jpg";
    }
  }
  $ext = $types[$info[2]];
  return move_uploaded_file($f['tmp_name'], "$dir/$name.$ext") ? "uploads/$name.$ext" : null;
}

function imgurl(array $p): string { $i = $p['img'] ?? ''; if ($i === '') return ''; return str_starts_with($i, 'uploads/') ? '../../' . $i : '../' . $i; }

/* ---------- views ---------- */
$cats = array_values(array_unique(array_merge(['Gajra', 'Bags', 'Hats', 'Hair', 'Charms', 'Baby'], array_column($P, 'cat'))));
$badges = ['', 'Bestseller', 'New', 'Gift pick', 'Sale', 'Sold out'];
$fl = $_SESSION['flash'] ?? null; unset($_SESSION['flash']);

page_head('Products');
echo '<header class="top"><a class="brand" href="./"><img src="../logo-mark.png" alt=""><span>Loops & Knots</span><em>Portal</em></a><nav><a href="./">Products</a><a href="?a=settings">Settings</a><a href="../" target="_blank" rel="noopener">View shop ↗</a><a href="?a=logout">Log out</a></nav></header><main class="wrap">';
if ($fl) echo '<div class="flash ' . h($fl[1]) . '">' . h($fl[0]) . '</div>';

if ($action === 'new' || $action === 'edit') {
  $it = ['n' => '', 'p' => '', 'cat' => '', 'd' => '', 'b' => ''];
  if ($action === 'edit') { $i = $idx($_GET['id'] ?? ''); if ($i === false) go(); $it = $P[$i]; }
  $u = imgurl($it);
  echo '<a class="back" href="./">← All products</a><h1>' . ($action === 'new' ? 'Add a product' : 'Edit product') . '</h1>';
  echo '<form class="form" method="post" enctype="multipart/form-data"><input type="hidden" name="csrf" value="' . csrf() . '"><input type="hidden" name="a" value="save"><input type="hidden" name="id" value="' . h($it['id'] ?? '') . '">';
  echo '<div class="ph"><label class="drop" id="drop">' . ($u ? '<img id="prev" src="' . h($u) . '" alt="">' : '<img id="prev" alt="" hidden>') . '<span>' . ($u ? 'Tap to change photo' : (!empty($it['a']) ? 'Drawing for now. Tap to add a real photo' : 'Tap to add a photo')) . '</span><input type="file" name="img" id="img" accept="image/jpeg,image/png,image/webp"' . ($action === 'new' ? ' required' : '') . '></label></div>';
  echo '<div class="fields"><label>Product name<input name="n" value="' . h($it['n']) . '" maxlength="80" required></label>';
  echo '<div class="two"><label>Price (Rs)<input name="p" inputmode="numeric" pattern="[0-9,]*" value="' . h($it['p']) . '" required></label><label>Category<input name="cat" list="cats" value="' . h($it['cat']) . '" maxlength="30" required></label></div><datalist id="cats">';
  foreach ($cats as $c) echo '<option value="' . h($c) . '">';
  echo '</datalist><label>Description<textarea name="d" rows="3" maxlength="400">' . h($it['d']) . '</textarea></label><label>Label on photo<select name="b">';
  foreach ($badges as $b) echo '<option value="' . h($b) . '"' . (($it['b'] ?? '') === $b ? ' selected' : '') . '>' . ($b === '' ? 'None' : h($b)) . '</option>';
  echo '</select></label><label class="chk"><input type="checkbox" name="hide" value="1"' . (!empty($it['h']) ? ' checked' : '') . '> Hide from shop (e.g. out of stock)</label><div class="acts"><button class="btn">' . ($action === 'new' ? 'Add product' : 'Save changes') . '</button><a class="btn ghost" href="./">Cancel</a></div></div></form>';
} elseif ($action === 'settings') {
  echo '<h1>Settings</h1><form class="form one" method="post"><input type="hidden" name="csrf" value="' . csrf() . '"><input type="hidden" name="a" value="pass"><div class="fields"><h2>Change password</h2><label>Current password<input type="password" name="p0" required autocomplete="current-password"></label><label>New password<input type="password" name="p1" minlength="8" required autocomplete="new-password"></label><label>Repeat new password<input type="password" name="p2" minlength="8" required autocomplete="new-password"></label><div class="acts"><button class="btn">Change password</button></div></div></form>';
} else {
  $vis = count(array_filter($P, fn($p) => empty($p['h'])));
  echo '<div class="bar"><div><h1>Products</h1><p class="mute">' . count($P) . ' products · ' . $vis . ' visible in shop</p></div><a class="btn" href="?a=new">+ Add product</a></div>';
  echo '<input class="q" id="q" type="search" placeholder="Search products" aria-label="Search products"><div class="list" id="list">';
  $n = count($P);
  foreach ($P as $k => $p) {
    $u = imgurl($p); $tok = csrf(); $id = h($p['id']);
    echo '<div class="row' . (!empty($p['h']) ? ' off' : '') . '" id="' . $id . '" data-s="' . h(mb_strtolower($p['n'] . ' ' . $p['cat'])) . '"><div class="th">' . ($u ? '<img src="' . h($u) . '" alt="" loading="lazy">' : '<span>Drawing</span>') . '</div>';
    echo '<div class="info"><b>' . h($p['n']) . '</b><small>' . h($p['cat']) . (!empty($p['b']) ? ' · ' . h($p['b']) : '') . (!empty($p['h']) ? ' · <i>Hidden</i>' : '') . (empty($p['img']) ? ' · <i>Needs photo</i>' : '') . '</small></div><div class="pr">Rs ' . number_format((int)$p['p']) . '</div><div class="ops">';
    echo '<form method="post"><input type="hidden" name="csrf" value="' . $tok . '"><input type="hidden" name="a" value="move"><input type="hidden" name="id" value="' . $id . '"><button name="dir" value="-1" title="Move up" aria-label="Move up"' . ($k === 0 ? ' disabled' : '') . '>↑</button><button name="dir" value="1" title="Move down" aria-label="Move down"' . ($k === $n - 1 ? ' disabled' : '') . '>↓</button></form>';
    echo '<form method="post"><input type="hidden" name="csrf" value="' . $tok . '"><input type="hidden" name="a" value="toggle"><input type="hidden" name="id" value="' . $id . '"><button title="' . (!empty($p['h']) ? 'Show in shop' : 'Hide from shop') . '">' . (!empty($p['h']) ? 'Show' : 'Hide') . '</button></form>';
    echo '<a class="ed" href="?a=edit&amp;id=' . urlencode($p['id']) . '">Edit</a>';
    echo '<form method="post" class="del"><input type="hidden" name="csrf" value="' . $tok . '"><input type="hidden" name="a" value="delete"><input type="hidden" name="id" value="' . $id . '"><button class="rm" data-n="' . h($p['n']) . '">Delete</button></form></div></div>';
  }
  echo '</div>';
}
echo '</main>'; page_foot();

function page_head(string $t): void { ?>
<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex"><title><?= h($t) ?> · Loops & Knots Portal</title>
<link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Allura&family=Cormorant+Garamond:wght@500;600&family=Jost:wght@300;400;500&display=swap">
<style>
:root{--bg:#fffdfc;--alt:#f8f0f1;--blush:#fbeff1;--ink:#1f1a1b;--mute:#6f6467;--wine:#7a1f33;--line:#ecdfe1;color-scheme:light}
*{box-sizing:border-box;min-width:0}body{margin:0;background:var(--bg);color:var(--ink);font:400 15px/1.55 Jost,system-ui,sans-serif}
h1,h2{font-family:"Cormorant Garamond",Georgia,serif;font-weight:500;margin:0;line-height:1.1}h1{font-size:38px}h2{font-size:26px;margin-bottom:6px}
a{color:inherit}.mute{color:var(--mute);margin:4px 0 0}
.btn{display:inline-flex;align-items:center;justify-content:center;min-height:46px;padding:0 22px;border:1px solid var(--wine);background:var(--wine);color:#fff;border-radius:999px;font:inherit;font-weight:500;text-decoration:none;cursor:pointer}
.btn.ghost{background:none;color:var(--ink);border-color:var(--line)}
input,textarea,select{font:inherit;font-size:16px;width:100%;padding:11px 14px;border:1px solid var(--line);border-radius:12px;background:#fff;color:var(--ink);margin-top:6px}
input:focus,textarea:focus,select:focus{outline:2px solid var(--wine);outline-offset:1px;border-color:transparent}
label{display:block;font-weight:500;font-size:14px}
.top{display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:10px 20px;padding:12px clamp(16px,4vw,40px);background:var(--blush);border-bottom:1px solid var(--line);position:sticky;top:0;z-index:5}
.brand{display:flex;align-items:center;gap:8px;text-decoration:none}.brand img{width:36px;height:36px;border-radius:50%}.brand span{font:400 30px/1 Allura,cursive;color:var(--wine)}.brand em{font-style:normal;font-size:12px;background:var(--wine);color:#fff;padding:2px 8px;border-radius:999px}
.top nav{display:flex;gap:4px;flex-wrap:wrap}.top nav a{text-decoration:none;padding:8px 12px;border-radius:999px;color:var(--mute)}.top nav a:hover{background:#fff;color:var(--ink)}
.wrap{max-width:980px;margin:0 auto;padding:26px clamp(16px,4vw,40px) 80px}
.flash{padding:12px 16px;border-radius:12px;margin-bottom:20px;background:#eaf5ec;color:#1f5a2e}.flash.err{background:#fdecee;color:#8a1c2c}
.bar{display:flex;flex-wrap:wrap;justify-content:space-between;align-items:end;gap:14px;margin-bottom:18px}
.q{margin:0 0 14px;border-radius:999px;background:var(--alt);border:0}
.list{display:grid;gap:10px}
.row{display:grid;grid-template-columns:64px minmax(0,1fr) auto auto;gap:14px;align-items:center;padding:10px;border:1px solid var(--line);border-radius:16px;background:#fff}
.row.off{opacity:.55}
.th{width:64px;height:76px;border-radius:10px;overflow:hidden;background:var(--alt);display:grid;place-items:center;font-size:11px;color:var(--mute)}.th img{width:100%;height:100%;object-fit:cover}
.info b{display:block;font-weight:500}.info small{color:var(--mute)}.info i{font-style:normal;color:var(--wine)}
.pr{font-weight:500;color:var(--wine);white-space:nowrap}
.ops{display:flex;gap:6px;align-items:center;flex-wrap:wrap;justify-content:flex-end}.ops form{display:flex;gap:4px;margin:0}
.ops button,.ops a.ed{min-height:38px;min-width:38px;padding:0 12px;border:1px solid var(--line);background:#fff;border-radius:999px;font:inherit;font-size:14px;cursor:pointer;text-decoration:none;display:inline-flex;align-items:center;justify-content:center;color:var(--ink)}
.ops button:disabled{opacity:.3;cursor:default}.ops a.ed{background:var(--ink);color:#fff;border-color:var(--ink)}.ops .rm{color:#a3162c}
.back{display:inline-block;margin-bottom:10px;color:var(--mute);text-decoration:none}
.form{display:grid;grid-template-columns:minmax(0,320px) minmax(0,1fr);gap:28px;margin-top:20px}.form.one{grid-template-columns:minmax(0,480px)}
.fields{display:grid;gap:16px}.two{display:grid;grid-template-columns:1fr 1fr;gap:14px}
.drop{display:grid;place-items:center;aspect-ratio:4/5;border:2px dashed var(--line);border-radius:18px;background:var(--alt);cursor:pointer;overflow:hidden;position:relative;text-align:center;color:var(--mute);font-weight:400}
.drop img{position:absolute;inset:0;width:100%;height:100%;object-fit:cover}.drop span{position:relative;background:rgba(255,255,255,.9);padding:6px 12px;border-radius:999px;font-size:13px}
.drop input{position:absolute;inset:0;opacity:0;cursor:pointer;margin:0}
.chk{display:flex;gap:10px;align-items:center;font-weight:400}.chk input{width:20px;height:20px;margin:0;accent-color:var(--wine)}
.acts{display:flex;gap:10px;flex-wrap:wrap}
.auth{min-height:100vh;display:grid;place-items:center;padding:20px;background:linear-gradient(180deg,var(--blush),var(--bg))}
.box{width:min(380px,100%);background:#fff;border:1px solid var(--line);border-radius:24px;padding:34px 28px;text-align:center;display:grid;gap:12px;box-shadow:0 30px 60px -30px rgba(122,31,51,.3)}
.box img{width:64px;height:64px;border-radius:50%;margin:0 auto}.box form{display:grid;gap:14px;text-align:left;margin-top:6px}.box .btn{width:100%}
.err{color:#a3162c;margin:0}
@media(max-width:700px){h1{font-size:32px}.form{grid-template-columns:minmax(0,1fr)}.drop{aspect-ratio:1;max-width:340px}
.row{grid-template-columns:56px minmax(0,1fr) auto;gap:10px}.th{width:56px;height:66px}.ops{grid-column:1/-1;justify-content:flex-start}
.top nav a{padding:6px 10px;font-size:14px}}
</style></head><body>
<?php }
function page_foot(): void { ?>
<script>
document.querySelectorAll('.del').forEach(f=>f.addEventListener('submit',e=>{if(!confirm('Delete “'+f.querySelector('.rm').dataset.n+'”? This cannot be undone.'))e.preventDefault()}));
const q=document.getElementById('q');if(q)q.addEventListener('input',()=>{const v=q.value.trim().toLowerCase();document.querySelectorAll('.row').forEach(r=>r.hidden=v&&!r.dataset.s.includes(v))});
const fi=document.getElementById('img'),pv=document.getElementById('prev');if(fi)fi.addEventListener('change',()=>{const f=fi.files[0];if(!f)return;pv.src=URL.createObjectURL(f);pv.hidden=false;fi.closest('.drop').querySelector('span').textContent='Tap to change photo'});
</script></body></html>
<?php }
