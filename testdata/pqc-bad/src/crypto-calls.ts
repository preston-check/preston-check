import crypto from 'crypto';

export const keys = () => crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
export const signer = () => crypto.createSign('SHA256');
export const algo = { name: 'ECDSA', namedCurve: 'P-256' };
export const edAlg = 'EdDSA';
