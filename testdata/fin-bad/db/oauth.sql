CREATE TABLE integration_tokens (
  id BIGINT PRIMARY KEY,
  provider VARCHAR(40),
  refresh_token TEXT,
  access_token TEXT
);
