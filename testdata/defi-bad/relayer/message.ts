import { createHash } from 'crypto'

// Fixture for the P-393 test: the hashed message is the raw concatenation of variable-length fields.
export function buildMessage(chain: Buffer, recipient: Buffer, asset: Buffer, amount: Buffer): Buffer {
  const msg = Buffer.concat([chain, recipient, asset, amount])
  return createHash('sha256').update(msg).digest()
}
