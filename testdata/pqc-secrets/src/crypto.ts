import crypto from 'crypto';

export const enc = (iv: Buffer) => crypto.createCipheriv('aes-128-gcm', Buffer.from('0123456789abcdef0123456789abcdef', 'hex'), iv);
