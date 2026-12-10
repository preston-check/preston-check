CREATE TABLE integration_tokens (
  id BIGINT PRIMARY KEY,
  provider VARCHAR(40),
  refresh_token TEXT,
  expires_at TIMESTAMP,
  rotated_at TIMESTAMP
);
