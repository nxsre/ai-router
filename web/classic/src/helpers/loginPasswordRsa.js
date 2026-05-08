/*
Copyright (C) 2025 QuantumNous

This program is free software: you can redistribute it and/or modify
it under the terms of the GNU Affero General Public License as
published by the Free Software Foundation, either version 3 of the
License, or (at your option) any later version.

This program is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
GNU Affero General Public License for more details.

You should have received a copy of the GNU Affero General Public License
along with this program. If not, see <https://www.gnu.org/licenses/>.

For commercial licensing, please contact support@quantumnous.com
*/

import JSEncrypt from 'jsencrypt';

/**
 * RSA PKCS#1 v1.5 加密后与 Go `rsa.DecryptPKCS1v15` 对应；
 * 使用 JSEncrypt 以便在 http://局域网 等非 secure context 下可用（无需 Web Crypto subtle）。
 *
 * @param {string} pemPublicKey PKIX PEM 公钥（与 /api/status 中 login_password_rsa_public_key 一致）
 * @param {string} plaintext 原始密码
 * @returns {string} Base64 密文
 */
export function encryptLoginPasswordRSA(pemPublicKey, plaintext) {
  const enc = new JSEncrypt();
  enc.setPublicKey(pemPublicKey);
  const out = enc.encrypt(plaintext);
  if (!out) {
    throw new Error('RSA_ENCRYPT_FAILED');
  }
  return out;
}
