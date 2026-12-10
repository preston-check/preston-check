// Early adopter code: SIKE for key exchange, round-3 Kyber for KEM.
use pqcrypto_sike::sikep434;
use pqcrypto_kyber::kyber768;

pub fn agree() {
    let (pk, sk) = kyber768::keypair();
    let _ = (pk, sk, sikep434::keypair);
}
