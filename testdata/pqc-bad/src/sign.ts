import jwt from 'jsonwebtoken';

export const issueToken = (claims: object, privateKey: string) =>
  jwt.sign(claims, privateKey, { algorithm: 'RS256' });
