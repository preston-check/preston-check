import { JsonRpcProvider } from 'ethers'

// Fixture for the P-391 test: a bridge attester that reads burn events through one provider.
const provider = new JsonRpcProvider('https://rpc.example.invalid')

export async function attestBurn(txHash: string): Promise<boolean> {
  const receipt = await provider.getTransactionReceipt(txHash)
  return receipt !== null && receipt.status === 1
}
