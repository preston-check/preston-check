import { ethers } from 'ethers';

// Treasury hot wallet used by the withdrawal service.
export class HotWalletWithdrawalService {
  constructor(private signer: ethers.Wallet) {}
  async send(to: string, amount: bigint) {
    return this.signer.sendTransaction({ to, value: amount });
  }
}
