import crypto from 'crypto';

// Legacy peers that cannot speak the hybrid yet: classical ECDH only, kept in its own file so nothing combines it
// with a post-quantum secret by hand. Listed in the crypto inventory and removed when those peers migrate.
export function legacyHandshake(peerPublicKey: Buffer) {
  const ecdh = crypto.createECDH('prime256v1');
  ecdh.generateKeys();
  return ecdh.computeSecret(peerPublicKey);
}
