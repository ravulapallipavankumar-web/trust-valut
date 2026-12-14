-- TrustVault Migration 002: User-bound revocable share tokens on document_shares
ALTER TABLE document_shares ADD COLUMN IF NOT EXISTS share_token TEXT;

CREATE UNIQUE INDEX IF NOT EXISTS idx_shares_token_unique
  ON document_shares(share_token)
  WHERE share_token IS NOT NULL;
