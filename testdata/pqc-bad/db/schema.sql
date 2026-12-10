CREATE TABLE attestations (
  id BIGINT PRIMARY KEY,
  signature VARCHAR(128) NOT NULL,
  public_key VARCHAR(66) NOT NULL
);
