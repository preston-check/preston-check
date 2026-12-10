import { ethers } from 'ethers';

export const isDelegated = async (provider: ethers.Provider, addr: string) =>
  (await provider.getCode(addr)).startsWith('0xef0100');

export const isEOAAddress = (a: string) => /^0x[0-9a-fA-F]{40}$/.test(a);
