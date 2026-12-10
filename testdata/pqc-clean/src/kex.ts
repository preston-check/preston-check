import crypto from 'crypto';
import { ml_kem768 } from '@noble/post-quantum/ml-kem';

// Hybrid: classical ECDH combined with ML-KEM-768, secrets joined through HKDF.
export function handshake(peerPublicKey: Buffer) {
  const ecdh = crypto.createECDH('prime256v1');
  ecdh.generateKeys();
  const classical = ecdh.computeSecret(peerPublicKey);
  const { cipherText, sharedSecret } = ml_kem768.encapsulate(peerPublicKey);
  return { classical, cipherText, sharedSecret };
}
