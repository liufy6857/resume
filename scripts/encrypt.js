'use strict';
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const password = process.argv[2];
if (!password) { console.error('用法: node encrypt_resume.js <密码>'); process.exit(1); }

const repoDir = '/Users/liufengyuan/Documents/默认项目/Github-博客/简历';
const plainPath = path.join(repoDir, 'resume-source.html');
const plaintext = fs.readFileSync(plainPath, 'utf8');
// 明文源 = resume-source.html(本地维护源码,已被 .gitignore 忽略,切勿上传)

// 2. 加密: PBKDF2(SHA-256, 600000) 派生 AES-256-GCM 密钥
const salt = crypto.randomBytes(16);
const iv = crypto.randomBytes(12); // GCM 推荐 12 字节
const iterations = 600000;
const key = crypto.pbkdf2Sync(password, salt, iterations, 32, 'sha256');
const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
const ct = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
const tag = cipher.getAuthTag(); // 16 字节认证标签
const ciphertext = Buffer.concat([ct, tag]); // Web Crypto 期望 [密文||tag]

const saltB64 = salt.toString('base64');
const ivB64 = iv.toString('base64');
const cipherB64 = ciphertext.toString('base64');

// 3. 自验证: 用同样参数解密还原, 对比明文
const key2 = crypto.pbkdf2Sync(password, salt, iterations, 32, 'sha256');
const decipher = crypto.createDecipheriv('aes-256-gcm', key2, iv);
decipher.setAuthTag(ciphertext.slice(-16));
const restored = Buffer.concat([decipher.update(ciphertext.slice(0, -16)), decipher.final()]).toString('utf8');
if (restored !== plaintext) { console.error('❌ 解密验证失败!'); process.exit(1); }
console.log('✅ 解密验证通过 (密文 ' + ciphertext.length + ' 字节, 明文 ' + Buffer.byteLength(plaintext) + ' 字节)');

// 4. 生成锁页 index.html
const lockHtml = `<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex, nofollow">
<meta name="theme-color" content="#0a0a14">
<title>简历访问验证 · 刘丰源</title>
<link rel="icon" type="image/svg+xml" href="/favicon.svg">
<style>
  :root { --bg:#0a0a14; --bg2:#0d0d1a; --panel:rgba(20,20,38,.8); --accent1:#bd93f9; --accent2:#ff79c6; --accent3:#8be9fd; --text:#e6e6f0; --muted:#8b8ba7; --border:rgba(189,147,249,.2); }
  * { margin:0; padding:0; box-sizing:border-box; }
  html, body { height:100%; }
  body { font-family:-apple-system,BlinkMacSystemFont,"PingFang SC","Hiragino Sans GB","Microsoft YaHei",sans-serif; background:var(--bg); color:var(--text); display:flex; align-items:center; justify-content:center; position:relative; overflow:hidden; }
  body::before { content:""; position:absolute; inset:0; background:radial-gradient(800px 500px at 20% 10%, rgba(189,147,249,.12), transparent 60%), radial-gradient(700px 500px at 85% 90%, rgba(255,121,198,.10), transparent 55%), radial-gradient(500px 400px at 70% 20%, rgba(139,233,253,.08), transparent 60%); }
  .lock-card { position:relative; z-index:1; width:min(420px, calc(100vw - 48px)); padding:44px 40px 36px; background:var(--panel); border:1px solid var(--border); border-radius:18px; backdrop-filter:blur(14px); box-shadow:0 24px 70px rgba(0,0,0,.5); }
  .brand-mark { font-family:"SF Mono",Menlo,Consolas,monospace; font-size:44px; font-weight:800; letter-spacing:-.03em; color:var(--accent1); line-height:1; }
  .brand-mark span { color:var(--accent2); }
  .lock-kicker { margin-top:18px; font-family:"SF Mono",Menlo,Consolas,monospace; font-size:11px; letter-spacing:.28em; color:var(--accent3); text-transform:uppercase; }
  h1 { margin-top:8px; font-size:30px; font-weight:700; letter-spacing:-.02em; }
  h1 span { color:var(--accent2); }
  .lock-description { margin-top:8px; font-size:14px; color:var(--muted); }
  form { margin-top:26px; display:flex; flex-direction:column; gap:12px; }
  label { font-size:12px; color:var(--muted); letter-spacing:.05em; }
  input[type="password"] { width:100%; padding:13px 15px; font-size:15px; color:var(--text); background:rgba(10,10,20,.6); border:1px solid var(--border); border-radius:10px; outline:none; transition:border-color .2s; }
  input[type="password"]:focus { border-color:var(--accent1); }
  button { display:flex; align-items:center; justify-content:center; gap:8px; width:100%; padding:13px; font-size:15px; font-weight:600; color:#0a0a14; background:linear-gradient(135deg,var(--accent1),var(--accent2)); border:none; border-radius:10px; cursor:pointer; transition:opacity .2s, transform .1s; }
  button:hover { opacity:.92; }
  button:active { transform:translateY(1px); }
  button:disabled { opacity:.55; cursor:not-allowed; }
  button svg { fill:none; stroke:currentColor; stroke-width:1.6; stroke-linecap:round; stroke-linejoin:round; }
  #unlock-message { min-height:18px; font-size:13px; color:var(--accent2); text-align:center; }
  #unlock-message.ok { color:var(--accent3); }
  noscript { display:block; margin-top:14px; font-size:13px; color:var(--muted); text-align:center; }
  .lock-foot { position:absolute; bottom:22px; left:0; right:0; z-index:1; text-align:center; font-size:12px; color:var(--muted); }
  .lock-foot a { color:var(--accent1); text-decoration:none; }
</style>
</head>
<body>
<main class="lock-card">
  <div class="brand-mark" aria-hidden="true">F<span>.</span></div>
  <p class="lock-kicker">PRIVATE RESUME</p>
  <h1>欢迎访问<span>.</span></h1>
  <p class="lock-description">请输入密码查看简历。</p>
  <form id="unlock-form" data-salt="${saltB64}" data-iv="${ivB64}" data-ciphertext="${cipherB64}" data-iterations="${iterations}">
    <label for="password">访问密码</label>
    <input id="password" type="password" autocomplete="current-password" required autofocus>
    <button type="submit">查看简历 <svg viewBox="0 0 16 16" width="16" height="16" aria-hidden="true"><path d="M4 12 12 4M5 4h7v7"/></svg></button>
    <p id="unlock-message" role="status" aria-live="polite"></p>
  </form>
  <noscript>请启用 JavaScript 后输入密码。</noscript>
</main>
<footer class="lock-foot">刘丰源 · 个人简历 · <a href="https://resume.omom.cc/">resume.omom.cc</a></footer>
<script src="/js/unlock.js" defer></script>
</body>
</html>
`;

fs.writeFileSync(path.join(repoDir, 'index.html'), lockHtml);
console.log('✅ 锁页 index.html 已生成');
console.log('  salt  = ' + saltB64);
console.log('  iv    = ' + ivB64);
console.log('  cipher= ' + cipherB64.length + ' 字符');
console.log('  iter  = ' + iterations);