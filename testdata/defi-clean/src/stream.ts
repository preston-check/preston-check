// Fixture look-alike: concatenating response chunks is not message construction (no hash or signature in this file).
export function collect(chunks: Buffer[]): Buffer {
  return Buffer.concat([...chunks])
}

export function join(a: Buffer, b: Buffer, c: Buffer): Buffer {
  return Buffer.concat([a, b, c])
}
