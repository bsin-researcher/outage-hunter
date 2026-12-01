-- Acme API: core schema
CREATE TABLE accounts (
  id         BIGSERIAL PRIMARY KEY,
  email      text NOT NULL UNIQUE,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE events (
  id         SERIAL PRIMARY KEY,
  account_id bigint NOT NULL REFERENCES accounts(id),
  kind       text NOT NULL,
  payload    jsonb,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE api_tokens (
  id         BIGSERIAL PRIMARY KEY,
  account_id integer NOT NULL REFERENCES accounts(id),
  token_hash text NOT NULL
);
