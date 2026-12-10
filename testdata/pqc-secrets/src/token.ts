import jwt from 'jsonwebtoken';

export const issue = (claims: object) => jwt.sign(claims, "fixture-hmac-secret-value", { algorithm: 'RS256' });
