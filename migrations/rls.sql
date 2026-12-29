-- UniAudit : rôle applicatif, Row Level Security et tables en ajout seul (CDC §9, §10).
-- Exécuté par la migration 0002 avec le rôle propriétaire. :app_password est substitué.

-- Sur un hébergeur managé (Render), le rôle de migration peut ne pas avoir CREATEROLE :
-- dans ce cas on conserve le rôle propriétaire non-superuser de l'hébergeur (RLS FORCE ci-dessous).
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'uniaudit_app') THEN
    CREATE ROLE uniaudit_app LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE;
  END IF;
  ALTER ROLE uniaudit_app WITH PASSWORD :'app_password';
EXCEPTION WHEN insufficient_privilege THEN
  RAISE NOTICE 'CREATE ROLE indisponible : repli sur le rôle propriétaire (RLS FORCE appliqué)';
END $$;

DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'uniaudit_app') THEN
    EXECUTE 'GRANT USAGE ON SCHEMA public TO uniaudit_app';
    EXECUTE 'GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO uniaudit_app';
    EXECUTE 'GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO uniaudit_app';
    EXECUTE 'REVOKE ALL ON alembic_version FROM uniaudit_app';
    EXECUTE 'GRANT SELECT ON alembic_version TO uniaudit_app';
    EXECUTE 'REVOKE UPDATE, DELETE, TRUNCATE ON evidence, audit_logs FROM uniaudit_app';
    EXECUTE 'GRANT UPDATE (legal_hold) ON evidence TO uniaudit_app';
    EXECUTE 'ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO uniaudit_app';
  END IF;
END $$;

-- Fonctions de contexte
CREATE OR REPLACE FUNCTION app_current_org() RETURNS uuid LANGUAGE sql STABLE AS
$$ SELECT NULLIF(current_setting('app.current_org', true), '')::uuid $$;
CREATE OR REPLACE FUNCTION app_current_user() RETURNS uuid LANGUAGE sql STABLE AS
$$ SELECT NULLIF(current_setting('app.user_id', true), '')::uuid $$;
CREATE OR REPLACE FUNCTION app_is_platform() RETURNS boolean LANGUAGE sql STABLE AS
$$ SELECT coalesce(current_setting('app.platform', true), 'off') = 'on' $$;

-- Politiques d'isolation sur toutes les tables métier
DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['services','assets','service_assets','ownership_validations','target_credentials',
    'org_control_overrides','schedules','audit_runs','results','evidence','findings','finding_events','tickets',
    'ticket_comments','correlations','scores','reports']
  LOOP
    EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', t);
    EXECUTE format('DROP POLICY IF EXISTS tenant_isolation ON %I', t);
    EXECUTE format('CREATE POLICY tenant_isolation ON %I USING (organization_id = app_current_org() OR app_is_platform())'
                   ' WITH CHECK (organization_id = app_current_org() OR app_is_platform())', t);
  END LOOP;
END $$;

ALTER TABLE organizations ENABLE ROW LEVEL SECURITY;
ALTER TABLE organizations FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation ON organizations;
CREATE POLICY tenant_isolation ON organizations
  USING (id = app_current_org() OR app_is_platform()
         OR id IN (SELECT organization_id FROM memberships m WHERE m.user_id = app_current_user()))
  WITH CHECK (id = app_current_org() OR app_is_platform());

-- Un utilisateur voit ses propres adhésions (liste de ses organisations) sans contexte d'organisation
ALTER TABLE memberships ENABLE ROW LEVEL SECURITY;
ALTER TABLE memberships FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation ON memberships;
CREATE POLICY tenant_isolation ON memberships
  USING (organization_id = app_current_org() OR user_id = app_current_user() OR app_is_platform())
  WITH CHECK (organization_id = app_current_org() OR app_is_platform());

-- Journal : lecture par organisation ; les événements hors organisation (connexion) sont plateforme
ALTER TABLE audit_logs ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit_logs FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_read ON audit_logs;
DROP POLICY IF EXISTS tenant_insert ON audit_logs;
CREATE POLICY tenant_read ON audit_logs FOR SELECT
  USING (organization_id = app_current_org() OR app_is_platform());
CREATE POLICY tenant_insert ON audit_logs FOR INSERT
  WITH CHECK (organization_id IS NULL OR organization_id = app_current_org() OR app_is_platform());

-- Ajout seul, y compris pour un rôle qui aurait reçu des droits par erreur.
-- Seule la purge contrôlée (fonction SECURITY DEFINER ci-dessous) peut supprimer.
CREATE OR REPLACE FUNCTION forbid_mutation() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF TG_OP = 'UPDATE' AND TG_TABLE_NAME = 'evidence'
     AND NEW.content = OLD.content AND NEW.sha256 = OLD.sha256 AND NEW.result_id = OLD.result_id THEN
    RETURN NEW; -- seule la conservation légale change
  END IF;
  IF TG_OP = 'DELETE' AND coalesce(current_setting('uniaudit.purge', true), 'off') = 'on'
     AND current_user <> 'uniaudit_app' THEN
    RETURN OLD;
  END IF;
  RAISE EXCEPTION 'table % en ajout seul : % interdit', TG_TABLE_NAME, TG_OP;
END $$;

DROP TRIGGER IF EXISTS evidence_append_only ON evidence;
CREATE TRIGGER evidence_append_only BEFORE UPDATE OR DELETE ON evidence
  FOR EACH ROW EXECUTE FUNCTION forbid_mutation();
DROP TRIGGER IF EXISTS audit_logs_append_only ON audit_logs;
CREATE TRIGGER audit_logs_append_only BEFORE UPDATE OR DELETE ON audit_logs
  FOR EACH ROW EXECUTE FUNCTION forbid_mutation();

-- Purge contrôlée selon retention_days, preuves sous conservation légale exclues
CREATE OR REPLACE FUNCTION uniaudit_purge(p_org uuid, p_before timestamptz) RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
DECLARE n integer;
BEGIN
  PERFORM set_config('uniaudit.purge', 'on', true);
  DELETE FROM results r WHERE r.organization_id = p_org AND r.checked_at < p_before
    AND NOT EXISTS (SELECT 1 FROM evidence e WHERE e.result_id = r.id AND e.legal_hold);
  GET DIAGNOSTICS n = ROW_COUNT;
  DELETE FROM audit_logs WHERE organization_id = p_org AND created_at < p_before;
  PERFORM set_config('uniaudit.purge', 'off', true);
  RETURN n;
END $$;
REVOKE ALL ON FUNCTION uniaudit_purge(uuid, timestamptz) FROM PUBLIC;
DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'uniaudit_app') THEN
    REVOKE ALL ON FUNCTION uniaudit_purge(uuid, timestamptz) FROM uniaudit_app;
    GRANT EXECUTE ON FUNCTION uniaudit_purge(uuid, timestamptz) TO uniaudit_app;
  END IF;
END $$;
