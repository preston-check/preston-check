import crypto from 'crypto';

export function wrapDataKey(dataKey: Buffer, backupPublicKey: string): Buffer {
  return crypto.publicEncrypt(
    { key: backupPublicKey, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING },
    dataKey,
  );
}
