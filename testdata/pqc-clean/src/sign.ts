import jwt from 'jsonwebtoken';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa';

// Short-lived tokens stay on ES256; long-lived artefacts are signed with ML-DSA-65.
export const issueToken = (claims: object, privateKey: string) =>
  jwt.sign(claims, privateKey, { algorithm: 'ES256', expiresIn: '15m' });

export const signArtefact = (msg: Uint8Array, secretKey: Uint8Array) => ml_dsa65.sign(secretKey, msg);
