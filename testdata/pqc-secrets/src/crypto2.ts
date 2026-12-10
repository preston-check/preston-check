import crypto from 'crypto';

export const enc2 = (iv: Buffer) => crypto.createCipheriv('aes-128-gcm', Buffer.from('fixture-key-0123-4567-89ab-cdef-0123', 'utf8'), iv);
