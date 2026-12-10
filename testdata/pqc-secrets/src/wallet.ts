import { Wallet } from 'ethers';

// Fixture only: these are obviously fake values.
const w = new Wallet("0xdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef");
const mnemonic = "test test test test test test test test test test test junk"; // bip39
export { w, mnemonic };
