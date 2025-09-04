const crypto = require('crypto');

/**
 * Creates an encryption utility with user-defined algorithm and IV length.
 * @param {Object} options
 * @param {string} options.algorithm - e.g. 'aes-256-ctr'
 * @param {Buffer|string} options.secretKey - 32-byte key
 * @param {number} options.ivLength - e.g. 16
 */
function createEncryptor({ algorithm = 'aes-256-ctr', secretKey, ivLength = 16 }) {
  if (!secretKey || secretKey.length !== 32) {
    throw new Error('secretKey must be a 32-byte Buffer or string');
  }

  function encrypt(text) {
    const iv = crypto.randomBytes(ivLength);
    const cipher = crypto.createCipheriv(algorithm, Buffer.from(secretKey), iv);
    const encrypted = Buffer.concat([cipher.update(text, 'utf8'), cipher.final()]);
    return {
      iv: iv.toString('hex'),
      content: encrypted.toString('hex'),
    };
  }

  function decrypt({ iv, content }) {
    const decipher = crypto.createDecipheriv(
      algorithm,
      Buffer.from(secretKey),
      Buffer.from(iv, 'hex')
    );
    const decrypted = Buffer.concat([
      decipher.update(Buffer.from(content, 'hex')),
      decipher.final(),
    ]);
    return decrypted.toString('utf8');
  }

  return { encrypt, decrypt };
}

module.exports = { createEncryptor };