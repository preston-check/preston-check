-- Card vault table, fixture only.
CREATE TABLE card_vault (
  id BIGINT PRIMARY KEY,
  holder_name VARCHAR(120),
  encrypted_pan BYTEA,
  encryption_key BYTEA, -- FINMARK581
  created_at TIMESTAMP
);
