'use strict';

const form = document.getElementById('unlock-form');
const password = document.getElementById('password');
const message = document.getElementById('unlock-message');
const submit = form.querySelector('button');

function decodeBase64(value) {
  return Uint8Array.from(atob(value), character => character.charCodeAt(0));
}

form.addEventListener('submit', async event => {
  event.preventDefault();
  if (!globalThis.crypto?.subtle) {
    message.textContent = '当前环境无法解密，请使用 HTTPS 或 localhost 访问。';
    return;
  }

  submit.disabled = true;
  message.textContent = '正在验证…';
  try {
    const material = await crypto.subtle.importKey(
      'raw', new TextEncoder().encode(password.value), 'PBKDF2', false, ['deriveKey']
    );
    const key = await crypto.subtle.deriveKey({
      name: 'PBKDF2',
      salt: decodeBase64(form.dataset.salt),
      iterations: Number(form.dataset.iterations),
      hash: 'SHA-256'
    }, material, { name: 'AES-GCM', length: 256 }, false, ['decrypt']);
    const plaintext = await crypto.subtle.decrypt({
      name: 'AES-GCM',
      iv: decodeBase64(form.dataset.iv)
    }, key, decodeBase64(form.dataset.ciphertext));
    const html = new TextDecoder().decode(plaintext);
    document.open();
    document.write(html);
    document.close();
  } catch (error) {
    message.textContent = error.name === 'OperationError'
      ? '密码错误，请重试。'
      : '无法解密简历，请检查浏览器环境后重试。';
    console.error('简历解密失败：', error);
    password.select();
  } finally {
    submit.disabled = false;
  }
});