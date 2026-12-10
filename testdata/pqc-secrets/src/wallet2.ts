import { Wallet } from 'ethers';

// Fixture only: obviously fake values, in the quote styles and shapes a naive redactor misses.
const single = new Wallet('0xdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef');
const ticks = new Wallet(`0xdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef`);
const mnemonic2: string = 'test test test test test test test test test test test junk'; // bip39
export { single, ticks, mnemonic2 };
