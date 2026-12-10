CREATE TABLE attestations (
  id BIGINT PRIMARY KEY,
  signature TEXT NOT NULL,
  public_key TEXT NOT NULL
);
