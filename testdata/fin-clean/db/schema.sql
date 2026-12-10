-- Envelope encryption: the wrapped data key is protected by a KMS key.
CREATE TABLE card_vault (
  id BIGINT PRIMARY KEY,
  encrypted_pan BYTEA,
  wrapped_key BYTEA,
  kms_key_id VARCHAR(256),
  created_at TIMESTAMP
);
