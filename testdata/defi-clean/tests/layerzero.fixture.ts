// Fixture: tests/ uses the flagged pattern on purpose (single DVN, threshold of one); every check must exclude it.
import { JsonRpcProvider } from 'ethers'

export const testOnlyConfig = {
  bridge: true,
  requiredDVNCount: 1,
  requiredDVNs: ['FIXTURE_TEST_DVN'],
  optionalDVNThreshold: 0,
  threshold: 1,
}

export const testProvider = new JsonRpcProvider('https://rpc.example.invalid')
export const attester = 'bridge attester verifier'
