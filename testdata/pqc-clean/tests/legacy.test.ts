import crypto from 'crypto';
const cipher = 'TLS_RSA_WITH_AES_128_CBC_SHA';
export const ecdh = () => crypto.createECDH('prime256v1');
