// The algorithm comes from configuration, so changing it is one deploy, not a code change.
export const SIGNING_ALGORITHM = process.env.SIGNING_ALG ?? 'ML-DSA-65';
