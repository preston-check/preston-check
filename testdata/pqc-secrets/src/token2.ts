import jwt from 'jsonwebtoken';

export const issue2 = () => jwt.sign({ sub: "u", role: "r" }, 'fixture-hmac-secret-two', { algorithm: "RS256" });
