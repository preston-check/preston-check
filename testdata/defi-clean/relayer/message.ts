import { createHash } from 'crypto'

// Fixture for the P-393 test: a length prefix in front of every field.
function lenPrefix(b: Buffer): Buffer {
  const l = Buffer.alloc(4)
  l.writeUInt32BE(b.length)
  return Buffer.concat([l, b])
}

export function buildMessage(chain: Buffer, recipient: Buffer, asset: Buffer, amount: Buffer): Buffer {
  const msg = Buffer.concat([lenPrefix(chain), lenPrefix(recipient), lenPrefix(asset), lenPrefix(amount)])
  return createHash('sha256').update(msg).digest()
}
