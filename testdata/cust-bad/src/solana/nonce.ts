import { SystemProgram } from '@solana/web3.js';

// Durable nonce so the transaction can be signed now and sent later.
export const ix = (noncePubkey: any, authorizedPubkey: any) =>
  SystemProgram.nonceAdvance({ noncePubkey, authorizedPubkey });
