import { HDKey } from '@scure/bip32';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa';

// Fresh address per deposit, derived from an extended public key.
export const depositAddressFor = (xpub: string, index: number) => HDKey.fromExtendedKey(xpub).deriveChild(index);
export const pqSigner = ml_dsa65;
