-- Vulnerable SaaS schema fixture containing intentional RLS, policy, index, and SECURITY DEFINER defects

CREATE TABLE workspaces (
  id UUID PRIMARY KEY,
  name TEXT NOT NULL,
  plan_tier TEXT NOT NULL DEFAULT 'starter',
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

ALTER TABLE workspaces ENABLE ROW LEVEL SECURITY;
ALTER TABLE workspaces FORCE ROW LEVEL SECURITY;

CREATE POLICY workspaces_tenant_isolation ON workspaces
  FOR ALL
  USING (id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
  WITH CHECK (id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid);

-- DEFECT 1: Missing ENABLE/FORCE ROW LEVEL SECURITY + missing FK index on workspace_id
CREATE TABLE billing_invoices (
  id UUID PRIMARY KEY,
  workspace_id UUID NOT NULL REFERENCES workspaces(id),
  amount_cents INTEGER NOT NULL,
  status TEXT NOT NULL DEFAULT 'open'
);

-- DEFECT 2: Permissive RLS policy USING (true) / WITH CHECK (true) leaks cross-tenant documents
CREATE TABLE workspace_documents (
  id UUID PRIMARY KEY,
  workspace_id UUID NOT NULL REFERENCES workspaces(id),
  title TEXT NOT NULL,
  body TEXT NOT NULL
);

CREATE INDEX idx_workspace_documents_workspace_id ON workspace_documents (workspace_id);

ALTER TABLE workspace_documents ENABLE ROW LEVEL SECURITY;
ALTER TABLE workspace_documents FORCE ROW LEVEL SECURITY;

CREATE POLICY allow_all_documents ON workspace_documents
  FOR ALL
  USING (true)
  WITH CHECK (true);

-- DEFECT 3: SECURITY DEFINER function missing SET search_path
CREATE OR REPLACE FUNCTION admin_reset_workspace(target_workspace UUID)
RETURNS VOID
LANGUAGE plpgsql
SECURITY DEFINER
AS $$
BEGIN
  UPDATE workspaces SET plan_tier = 'starter' WHERE id = target_workspace;
END;
$$;
