import { FallbackProvider, JsonRpcProvider } from 'ethers'

// Fixture for the P-391 test: a bridge attester that reads burn events through a quorum of providers.
const provider = new FallbackProvider(
  [
    new JsonRpcProvider('https://rpc-one.example.invalid'),
    new JsonRpcProvider('https://rpc-two.example.invalid'),
    new JsonRpcProvider('https://rpc-three.example.invalid'),
  ],
  undefined,
  { quorum: 2 },
)

export async function attestBurn(txHash: string): Promise<boolean> {
  const receipt = await provider.getTransactionReceipt(txHash)
  return receipt !== null && receipt.status === 1
}
