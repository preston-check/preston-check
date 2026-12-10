import { ethers } from 'ethers';

export const isEOA = async (provider: ethers.Provider, addr: string) =>
  (await provider.getCode(addr)) === '0x';
