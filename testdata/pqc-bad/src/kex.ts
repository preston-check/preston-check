import crypto from 'crypto';

export function handshake(peerPublicKey: Buffer): Buffer {
  const ecdh = crypto.createECDH('prime256v1');
  ecdh.generateKeys();
  return ecdh.computeSecret(peerPublicKey);
}
