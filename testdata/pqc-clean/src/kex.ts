import { ml_kem768_x25519 } from '@noble/post-quantum/hybrid';

// Hybrid: X-Wing, X25519 with ML-KEM-768 as one published construction. It binds both ciphertexts and the
// public key, so there is no hand-written combiner here (a hand-rolled hash of the two shared secrets binds neither).
export function handshake(recipientPublicKey: Uint8Array) {
  const { cipherText, sharedSecret } = ml_kem768_x25519.encapsulate(recipientPublicKey);
  return { cipherText, sharedSecret };
}
