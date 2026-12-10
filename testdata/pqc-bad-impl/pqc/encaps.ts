import { ml_kem768 } from '@noble/post-quantum/ml-kem';

// Deterministic encapsulation with a caller-supplied seed, used in the production path.
export const seal = (pk: Uint8Array, seed: Uint8Array) => ml_kem768.encapsulate_derand(pk, seed);
