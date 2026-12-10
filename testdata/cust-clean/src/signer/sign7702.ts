const ALLOWED_DELEGATES = new Set(['0x0000000000000000000000000000000000000000']);

export async function delegate(wallet: any, contractAddress: string, nonce: number) {
  if (!ALLOWED_DELEGATES.has(contractAddress)) throw new Error('delegate not allowed');
  const authorization = await wallet.signAuthorization({ contractAddress, nonce });
  return wallet.sendTransaction({ authorizationList: [authorization], to: wallet.address });
}
