import { SystemProgram } from '@solana/web3.js';

// Durable nonce, but every signed transaction carries an expiry and can be revoked.
export const MAX_AGE_SECONDS = 900;
export const ix = (noncePubkey: any, authorizedPubkey: any) =>
  SystemProgram.nonceAdvance({ noncePubkey, authorizedPubkey });
