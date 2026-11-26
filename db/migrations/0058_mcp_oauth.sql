-- OAuth 2.1 for the remote MCP server (/mcp), so Orange Inbox can be added
-- as a custom connector in Claude (and any other MCP client that does OAuth).
--
-- Flow: the client registers itself (RFC 7591, /mcp/oauth/register), sends
-- the user to /oauth/authorize (behind Cloudflare Access, so the user signs
-- in the usual way and approves on a consent page), then trades the code for
-- tokens at /mcp/oauth/token with PKCE. Every secret is stored only as its
-- SHA-256 hash, so a database read can't be replayed as a login.

-- Registered clients. Public clients only (PKCE, no client secret).
CREATE TABLE IF NOT EXISTS oauth_clients (
  id            TEXT PRIMARY KEY,          -- client_id handed to the client
  name          TEXT,                      -- client_name it reported (unverified)
  redirect_uris TEXT NOT NULL,             -- JSON array, matched exactly
  created_at    INTEGER NOT NULL DEFAULT (unixepoch())
);

-- Authorization codes: single use, minutes-long.
CREATE TABLE IF NOT EXISTS oauth_codes (
  code_hash      TEXT PRIMARY KEY,
  client_id      TEXT NOT NULL,
  user_id        TEXT NOT NULL,
  redirect_uri   TEXT NOT NULL,
  code_challenge TEXT NOT NULL,            -- PKCE S256 challenge
  scope          TEXT NOT NULL,
  resource       TEXT,                     -- RFC 8707 resource indicator, if sent
  expires_at     INTEGER NOT NULL
);

-- Access and refresh tokens. A refresh rotates: the old row is deleted when
-- the new pair is issued. Deleting a user's rows disconnects the client.
CREATE TABLE IF NOT EXISTS oauth_tokens (
  token_hash  TEXT PRIMARY KEY,
  kind        TEXT NOT NULL CHECK (kind IN ('access', 'refresh')),
  client_id   TEXT NOT NULL,
  user_id     TEXT NOT NULL,
  scope       TEXT NOT NULL,
  resource    TEXT,
  expires_at  INTEGER NOT NULL,
  created_at  INTEGER NOT NULL DEFAULT (unixepoch())
);

CREATE INDEX IF NOT EXISTS idx_oauth_tokens_user ON oauth_tokens(user_id, client_id);
CREATE INDEX IF NOT EXISTS idx_oauth_tokens_expiry ON oauth_tokens(expires_at);
CREATE INDEX IF NOT EXISTS idx_oauth_codes_expiry ON oauth_codes(expires_at);
