import { Wallet } from 'ethers';
import * as secp256k1 from '@noble/secp256k1';

const DEPOSIT_ADDRESS = "0x71C7656EC7ab88b098defB751B7401B5f6d8976F";

export const newSigner = () => Wallet.createRandom();
export const curve = secp256k1;
