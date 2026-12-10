// encryptionKey here is a function parameter, not a stored field.
export function encrypt(data: string, encryptionKey: string): string {
  const encryptedPan = data + encryptionKey.length;
  return encryptedPan;
}
