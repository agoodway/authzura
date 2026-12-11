CREATE SCHEMA IF NOT EXISTS $SCHEMA$;

--SPLIT--

CREATE TABLE $SCHEMA$.roles (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id text,
  name text NOT NULL CHECK (name COLLATE "C" ~ '^[a-z][a-z0-9_]*$'),
  description text,
  is_system boolean NOT NULL,
  base_role_id uuid,
  base_is_system boolean GENERATED ALWAYS AS (true) STORED,
  lock_version bigint NOT NULL DEFAULT 1 CHECK (lock_version > 0),
  inserted_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  CHECK (is_system = (tenant_id IS NULL)),
  CHECK (is_system = (base_role_id IS NULL)),
  UNIQUE (tenant_id, name),
  UNIQUE (id, is_system),
  FOREIGN KEY (base_role_id, base_is_system)
    REFERENCES $SCHEMA$.roles (id, is_system) ON DELETE RESTRICT
);

--SPLIT--

CREATE UNIQUE INDEX roles_system_name ON $SCHEMA$.roles (name) WHERE is_system;

--SPLIT--

CREATE TABLE $SCHEMA$.tracked_tables (
  table_schema text,
  table_name text,
  PRIMARY KEY (table_schema, table_name)
);

--SPLIT--

CREATE TABLE $SCHEMA$.tracked_functions (
  function_schema text,
  function_name text,
  PRIMARY KEY (function_schema, function_name)
);

--SPLIT--

CREATE TABLE $SCHEMA$.permissions (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  role_id uuid NOT NULL REFERENCES $SCHEMA$.roles ON DELETE CASCADE,
  table_schema text NOT NULL,
  table_name text NOT NULL,
  operation text NOT NULL CHECK (operation IN ('select', 'insert', 'update', 'delete')),
  columns text[] NOT NULL DEFAULT '{}' CHECK (NOT columns @> ARRAY['*']),
  filter jsonb CHECK (filter IS NULL OR filter ? 'v'),
  "check" jsonb CHECK ("check" IS NULL OR "check" ? 'v'),
  presets jsonb CHECK (presets IS NULL OR presets ? 'v'),
  row_limit integer CHECK (row_limit >= 0),
  allow_aggregations boolean NOT NULL DEFAULT false,
  root_fields text[],
  backend_only boolean NOT NULL DEFAULT false,
  UNIQUE (role_id, table_schema, table_name, operation),
  FOREIGN KEY (table_schema, table_name) REFERENCES $SCHEMA$.tracked_tables,
  CHECK (operation <> 'delete' OR cardinality(columns) = 0),
  CHECK (operation <> 'insert' OR filter IS NULL),
  CHECK (operation IN ('insert', 'update') OR ("check" IS NULL AND presets IS NULL)),
  CHECK (operation = 'select' OR (row_limit IS NULL AND NOT allow_aggregations AND root_fields IS NULL))
);

--SPLIT--

CREATE TABLE $SCHEMA$.relationships (
  table_schema text,
  table_name text,
  name text,
  kind text NOT NULL CHECK (kind IN ('object', 'array')),
  target_schema text NOT NULL,
  target_table text NOT NULL,
  local_columns text[] NOT NULL,
  remote_columns text[] NOT NULL,
  PRIMARY KEY (table_schema, table_name, name),
  FOREIGN KEY (table_schema, table_name) REFERENCES $SCHEMA$.tracked_tables,
  FOREIGN KEY (target_schema, target_table) REFERENCES $SCHEMA$.tracked_tables,
  CHECK (cardinality(local_columns) > 0 AND cardinality(local_columns) = cardinality(remote_columns))
);

--SPLIT--

CREATE TABLE $SCHEMA$.function_permissions (
  function_schema text,
  function_name text,
  role_id uuid,
  role_is_system boolean GENERATED ALWAYS AS (true) STORED,
  PRIMARY KEY (function_schema, function_name, role_id),
  FOREIGN KEY (function_schema, function_name) REFERENCES $SCHEMA$.tracked_functions,
  FOREIGN KEY (role_id, role_is_system) REFERENCES $SCHEMA$.roles (id, is_system) ON DELETE CASCADE
);

--SPLIT--

CREATE TABLE $SCHEMA$.user_roles (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id text NOT NULL,
  subject_type text NOT NULL DEFAULT 'user',
  subject_id text NOT NULL,
  role_id uuid NOT NULL REFERENCES $SCHEMA$.roles ON DELETE CASCADE,
  expires_at timestamptz,
  granted_by text,
  granted_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, subject_type, subject_id, role_id)
);

--SPLIT--

CREATE INDEX user_roles_subject ON $SCHEMA$.user_roles (tenant_id, subject_type, subject_id);

--SPLIT--

CREATE INDEX user_roles_role ON $SCHEMA$.user_roles (role_id);

--SPLIT--

CREATE TABLE $SCHEMA$.audit_events (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  occurred_at timestamptz NOT NULL DEFAULT now(),
  tenant_id text,
  actor text,
  kind text NOT NULL,
  role_id uuid,
  role_name text,
  subject_type text,
  subject_id text,
  before jsonb,
  after jsonb,
  reason text
);

--SPLIT--

CREATE INDEX audit_events_tenant_time ON $SCHEMA$.audit_events (tenant_id, occurred_at);

--SPLIT--

CREATE TABLE $SCHEMA$.policy_versions (
  partition text PRIMARY KEY CHECK (partition = 'system' OR partition ~ '^role:[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$'),
  version bigint NOT NULL
);

--SPLIT--

CREATE FUNCTION $SCHEMA$.reserve_role_name() RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, pg_temp
AS $body$
BEGIN
  IF current_setting('transaction_isolation') <> 'read committed' THEN
    RAISE EXCEPTION 'Reserving a role name requires read committed isolation';
  END IF;

  PERFORM pg_advisory_xact_lock(hashtextextended('authzura.role_name:' || NEW.name, 0));
  IF EXISTS (
    SELECT FROM $SCHEMA$.roles WHERE name = NEW.name AND is_system <> NEW.is_system
  ) THEN
    RAISE EXCEPTION 'System and tenant roles cannot share a name';
  END IF;
  RETURN NEW;
END;
$body$;

--SPLIT--

CREATE FUNCTION $SCHEMA$.roles_immutable() RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, pg_temp
AS $body$
BEGIN
  IF OLD.tenant_id IS DISTINCT FROM NEW.tenant_id OR OLD.is_system IS DISTINCT FROM NEW.is_system THEN
    RAISE EXCEPTION 'Role tenant and system status are immutable';
  END IF;
  RETURN NEW;
END;
$body$;

--SPLIT--

CREATE FUNCTION $SCHEMA$.user_roles_tenant() RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, pg_temp
AS $body$
BEGIN
  IF NOT EXISTS (
    SELECT FROM $SCHEMA$.roles
    WHERE id = NEW.role_id AND (is_system OR tenant_id = NEW.tenant_id)
    FOR KEY SHARE
  ) THEN
    RAISE EXCEPTION 'Role unavailable for this tenant';
  END IF;
  RETURN NEW;
END;
$body$;

--SPLIT--

CREATE FUNCTION $SCHEMA$.system_write_guard() RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, pg_temp
AS $body$
DECLARE
  guarded boolean;
BEGIN
  IF current_setting('authzura.system_write', true) IS DISTINCT FROM 'on' THEN
    IF TG_OP = 'TRUNCATE' THEN
      guarded := true;
    ELSIF TG_TABLE_NAME = 'roles' THEN
      guarded := OLD.is_system OR NEW.is_system;
    ELSIF TG_TABLE_NAME = 'permissions' THEN
      -- During a cascading delete the parent role has already passed its guard.
      guarded := EXISTS (
        SELECT FROM $SCHEMA$.roles WHERE id = OLD.role_id AND is_system
      );
      IF TG_OP <> 'DELETE' THEN
        guarded := guarded OR NOT EXISTS (
          SELECT FROM $SCHEMA$.roles WHERE id = NEW.role_id AND NOT is_system FOR KEY SHARE
        );
      END IF;
    ELSE
      guarded := true;
    END IF;
    IF guarded THEN
      RAISE EXCEPTION 'System policy changes require authzura.system_write';
    END IF;
  END IF;
  IF TG_OP = 'DELETE' THEN
    RETURN OLD;
  END IF;
  RETURN NEW;
END;
$body$;

--SPLIT--

CREATE FUNCTION $SCHEMA$.version_bump() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $body$
DECLARE
  previous text[] := '{}';
  current_keys text[] := '{}';
BEGIN
  IF TG_OP = 'TRUNCATE' THEN
    previous := ARRAY['system'];
  ELSIF TG_OP <> 'INSERT' THEN
    IF TG_TABLE_NAME = 'roles' THEN
      SELECT ARRAY(SELECT DISTINCT CASE WHEN is_system THEN 'system' ELSE 'role:' || id END
                   FROM old_rows) INTO previous;
    ELSIF TG_TABLE_NAME = 'permissions' THEN
      SELECT ARRAY(SELECT DISTINCT CASE WHEN r.is_system THEN 'system' ELSE 'role:' || p.role_id END
                   FROM old_rows p LEFT JOIN $SCHEMA$.roles r ON r.id = p.role_id) INTO previous;
    ELSIF EXISTS (SELECT FROM old_rows) THEN
      previous := ARRAY['system'];
    END IF;
  END IF;

  IF TG_OP NOT IN ('DELETE', 'TRUNCATE') THEN
    IF TG_TABLE_NAME = 'roles' THEN
      SELECT ARRAY(SELECT DISTINCT CASE WHEN is_system THEN 'system' ELSE 'role:' || id END
                   FROM new_rows) INTO current_keys;
    ELSIF TG_TABLE_NAME = 'permissions' THEN
      SELECT ARRAY(SELECT DISTINCT CASE WHEN r.is_system THEN 'system' ELSE 'role:' || p.role_id END
                   FROM new_rows p LEFT JOIN $SCHEMA$.roles r ON r.id = p.role_id) INTO current_keys;
    ELSIF EXISTS (SELECT FROM new_rows) THEN
      current_keys := ARRAY['system'];
    END IF;
  END IF;

  -- Acquire partition locks in a consistent order, once per affected key.
  INSERT INTO $SCHEMA$.policy_versions (partition, version)
  SELECT DISTINCT key, 1 FROM unnest(previous || current_keys) AS keys(key) ORDER BY key
  ON CONFLICT (partition) DO UPDATE SET version = policy_versions.version + 1;
  RETURN NULL;
END;
$body$;

--SPLIT--

REVOKE EXECUTE ON FUNCTION $SCHEMA$.version_bump() FROM PUBLIC;

--SPLIT--

CREATE TRIGGER reserve_role_name BEFORE INSERT OR UPDATE OF name ON $SCHEMA$.roles
FOR EACH ROW EXECUTE FUNCTION $SCHEMA$.reserve_role_name();

--SPLIT--

CREATE TRIGGER roles_immutable BEFORE UPDATE ON $SCHEMA$.roles
FOR EACH ROW EXECUTE FUNCTION $SCHEMA$.roles_immutable();

--SPLIT--

CREATE TRIGGER user_roles_tenant BEFORE INSERT OR UPDATE ON $SCHEMA$.user_roles
FOR EACH ROW EXECUTE FUNCTION $SCHEMA$.user_roles_tenant();

--SPLIT--

CREATE TRIGGER system_write_guard BEFORE INSERT OR UPDATE OR DELETE ON $SCHEMA$.roles
FOR EACH ROW EXECUTE FUNCTION $SCHEMA$.system_write_guard();

--SPLIT--

CREATE TRIGGER system_truncate_guard BEFORE TRUNCATE ON $SCHEMA$.roles
FOR EACH STATEMENT EXECUTE FUNCTION $SCHEMA$.system_write_guard();

--SPLIT--

CREATE TRIGGER version_bump_truncate AFTER TRUNCATE ON $SCHEMA$.roles
FOR EACH STATEMENT EXECUTE FUNCTION $SCHEMA$.version_bump();

--SPLIT--

CREATE TRIGGER version_bump_insert AFTER INSERT ON $SCHEMA$.roles
REFERENCING NEW TABLE AS new_rows
FOR EACH STATEMENT EXECUTE FUNCTION $SCHEMA$.version_bump();

--SPLIT--

CREATE TRIGGER version_bump_update AFTER UPDATE ON $SCHEMA$.roles
REFERENCING OLD TABLE AS old_rows NEW TABLE AS new_rows
FOR EACH STATEMENT EXECUTE FUNCTION $SCHEMA$.version_bump();

--SPLIT--

CREATE TRIGGER version_bump_delete AFTER DELETE ON $SCHEMA$.roles
REFERENCING OLD TABLE AS old_rows
FOR EACH STATEMENT EXECUTE FUNCTION $SCHEMA$.version_bump();

--SPLIT--

CREATE TRIGGER system_write_guard BEFORE INSERT OR UPDATE OR DELETE ON $SCHEMA$.permissions
FOR EACH ROW EXECUTE FUNCTION $SCHEMA$.system_write_guard();

--SPLIT--

CREATE TRIGGER system_truncate_guard BEFORE TRUNCATE ON $SCHEMA$.permissions
FOR EACH STATEMENT EXECUTE FUNCTION $SCHEMA$.system_write_guard();

--SPLIT--

CREATE TRIGGER version_bump_truncate AFTER TRUNCATE ON $SCHEMA$.permissions
FOR EACH STATEMENT EXECUTE FUNCTION $SCHEMA$.version_bump();

--SPLIT--

CREATE TRIGGER version_bump_insert AFTER INSERT ON $SCHEMA$.permissions
REFERENCING NEW TABLE AS new_rows
FOR EACH STATEMENT EXECUTE FUNCTION $SCHEMA$.version_bump();

--SPLIT--

CREATE TRIGGER version_bump_update AFTER UPDATE ON $SCHEMA$.permissions
REFERENCING OLD TABLE AS old_rows NEW TABLE AS new_rows
FOR EACH STATEMENT EXECUTE FUNCTION $SCHEMA$.version_bump();

--SPLIT--

CREATE TRIGGER version_bump_delete AFTER DELETE ON $SCHEMA$.permissions
REFERENCING OLD TABLE AS old_rows
FOR EACH STATEMENT EXECUTE FUNCTION $SCHEMA$.version_bump();

--SPLIT--

CREATE TRIGGER system_write_guard BEFORE INSERT OR UPDATE OR DELETE ON $SCHEMA$.relationships
FOR EACH ROW EXECUTE FUNCTION $SCHEMA$.system_write_guard();

--SPLIT--

CREATE TRIGGER system_truncate_guard BEFORE TRUNCATE ON $SCHEMA$.relationships
FOR EACH STATEMENT EXECUTE FUNCTION $SCHEMA$.system_write_guard();

--SPLIT--

CREATE TRIGGER version_bump_truncate AFTER TRUNCATE ON $SCHEMA$.relationships
FOR EACH STATEMENT EXECUTE FUNCTION $SCHEMA$.version_bump();

--SPLIT--

CREATE TRIGGER version_bump_insert AFTER INSERT ON $SCHEMA$.relationships
REFERENCING NEW TABLE AS new_rows
FOR EACH STATEMENT EXECUTE FUNCTION $SCHEMA$.version_bump();

--SPLIT--

CREATE TRIGGER version_bump_update AFTER UPDATE ON $SCHEMA$.relationships
REFERENCING OLD TABLE AS old_rows NEW TABLE AS new_rows
FOR EACH STATEMENT EXECUTE FUNCTION $SCHEMA$.version_bump();

--SPLIT--

CREATE TRIGGER version_bump_delete AFTER DELETE ON $SCHEMA$.relationships
REFERENCING OLD TABLE AS old_rows
FOR EACH STATEMENT EXECUTE FUNCTION $SCHEMA$.version_bump();

--SPLIT--

CREATE TRIGGER system_write_guard BEFORE INSERT OR UPDATE OR DELETE ON $SCHEMA$.tracked_tables
FOR EACH ROW EXECUTE FUNCTION $SCHEMA$.system_write_guard();

--SPLIT--

CREATE TRIGGER system_truncate_guard BEFORE TRUNCATE ON $SCHEMA$.tracked_tables
FOR EACH STATEMENT EXECUTE FUNCTION $SCHEMA$.system_write_guard();

--SPLIT--

CREATE TRIGGER version_bump_truncate AFTER TRUNCATE ON $SCHEMA$.tracked_tables
FOR EACH STATEMENT EXECUTE FUNCTION $SCHEMA$.version_bump();

--SPLIT--

CREATE TRIGGER version_bump_insert AFTER INSERT ON $SCHEMA$.tracked_tables
REFERENCING NEW TABLE AS new_rows
FOR EACH STATEMENT EXECUTE FUNCTION $SCHEMA$.version_bump();

--SPLIT--

CREATE TRIGGER version_bump_update AFTER UPDATE ON $SCHEMA$.tracked_tables
REFERENCING OLD TABLE AS old_rows NEW TABLE AS new_rows
FOR EACH STATEMENT EXECUTE FUNCTION $SCHEMA$.version_bump();

--SPLIT--

CREATE TRIGGER version_bump_delete AFTER DELETE ON $SCHEMA$.tracked_tables
REFERENCING OLD TABLE AS old_rows
FOR EACH STATEMENT EXECUTE FUNCTION $SCHEMA$.version_bump();

--SPLIT--

CREATE TRIGGER system_write_guard BEFORE INSERT OR UPDATE OR DELETE ON $SCHEMA$.tracked_functions
FOR EACH ROW EXECUTE FUNCTION $SCHEMA$.system_write_guard();

--SPLIT--

CREATE TRIGGER system_truncate_guard BEFORE TRUNCATE ON $SCHEMA$.tracked_functions
FOR EACH STATEMENT EXECUTE FUNCTION $SCHEMA$.system_write_guard();

--SPLIT--

CREATE TRIGGER version_bump_truncate AFTER TRUNCATE ON $SCHEMA$.tracked_functions
FOR EACH STATEMENT EXECUTE FUNCTION $SCHEMA$.version_bump();

--SPLIT--

CREATE TRIGGER version_bump_insert AFTER INSERT ON $SCHEMA$.tracked_functions
REFERENCING NEW TABLE AS new_rows
FOR EACH STATEMENT EXECUTE FUNCTION $SCHEMA$.version_bump();

--SPLIT--

CREATE TRIGGER version_bump_update AFTER UPDATE ON $SCHEMA$.tracked_functions
REFERENCING OLD TABLE AS old_rows NEW TABLE AS new_rows
FOR EACH STATEMENT EXECUTE FUNCTION $SCHEMA$.version_bump();

--SPLIT--

CREATE TRIGGER version_bump_delete AFTER DELETE ON $SCHEMA$.tracked_functions
REFERENCING OLD TABLE AS old_rows
FOR EACH STATEMENT EXECUTE FUNCTION $SCHEMA$.version_bump();

--SPLIT--

CREATE TRIGGER system_write_guard BEFORE INSERT OR UPDATE OR DELETE ON $SCHEMA$.function_permissions
FOR EACH ROW EXECUTE FUNCTION $SCHEMA$.system_write_guard();

--SPLIT--

CREATE TRIGGER system_truncate_guard BEFORE TRUNCATE ON $SCHEMA$.function_permissions
FOR EACH STATEMENT EXECUTE FUNCTION $SCHEMA$.system_write_guard();

--SPLIT--

CREATE TRIGGER version_bump_truncate AFTER TRUNCATE ON $SCHEMA$.function_permissions
FOR EACH STATEMENT EXECUTE FUNCTION $SCHEMA$.version_bump();

--SPLIT--

CREATE TRIGGER version_bump_insert AFTER INSERT ON $SCHEMA$.function_permissions
REFERENCING NEW TABLE AS new_rows
FOR EACH STATEMENT EXECUTE FUNCTION $SCHEMA$.version_bump();

--SPLIT--

CREATE TRIGGER version_bump_update AFTER UPDATE ON $SCHEMA$.function_permissions
REFERENCING OLD TABLE AS old_rows NEW TABLE AS new_rows
FOR EACH STATEMENT EXECUTE FUNCTION $SCHEMA$.version_bump();

--SPLIT--

CREATE TRIGGER version_bump_delete AFTER DELETE ON $SCHEMA$.function_permissions
REFERENCING OLD TABLE AS old_rows
FOR EACH STATEMENT EXECUTE FUNCTION $SCHEMA$.version_bump();
