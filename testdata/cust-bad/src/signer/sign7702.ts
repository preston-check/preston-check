import { createWalletClient, http } from 'viem';

// Signs an EIP-7702 authorization for whichever contract the caller names.
export async function delegate(wallet: any, contractAddress: string, nonce: number) {
  const authorization = await wallet.signAuthorization({ contractAddress, nonce });
  return wallet.sendTransaction({ authorizationList: [authorization], to: wallet.address });
}
export const client = (url: string) => createWalletClient({ transport: http(url) });
