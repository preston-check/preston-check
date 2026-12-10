// Fixture for the P-393 test: a run of appends builds the message that is then hashed.
pub fn build_message(chain: &[u8], recipient: &[u8], amount: &[u8]) -> Vec<u8> {
    let mut msg = Vec::new();
    msg.extend_from_slice(chain);
    msg.extend_from_slice(recipient);
    msg.extend_from_slice(amount);
    Sha256::digest(&msg).to_vec()
}
