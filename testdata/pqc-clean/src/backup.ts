import crypto from 'crypto';

// Hybrid ML-KEM wrapping lives in kex.ts; this remains the classical leg.
export function wrapDataKey(dataKey: Buffer, backupPublicKey: string): Buffer {
  return crypto.publicEncrypt(
    { key: backupPublicKey, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING },
    dataKey,
  );
}

export const cipher = 'aes-256-gcm';
