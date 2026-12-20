defmodule Authzura.Native.Policy do
  @moduledoc false
  # The native policy tables under the configured prefix: roles, permissions,
  # tracked tables and functions, relationships, function permissions and
  # policy versions. `cfg` is `Authzura.Sources.Native.config/1`, whose
  # `:prefix` is an escaped identifier. Reads return rows; `user_roles` lives
  # in `Authzura.Native.UserRoles` and `audit_events` in `Authzura.Native.Audit`.
  # `Authzura.Native.Policy.Rows` holds the migration-step statements;
  # `Rows.role_referenced?/2` also reads `user_roles`, in one statement.

  alias Authzura.Source
  alias Ecto.UUID

  @doc "Runs one statement on the policy repo, quietly."
  @spec query!(map(), String.t(), list()) :: Postgrex.Result.t()
  def query!(%{repo: repo}, sql, params \\ []),
    do: repo.query!(sql, params, Source.quiet([]))

  @spec role_id?(term()) :: boolean()
  def role_id?(id) when is_binary(id) and byte_size(id) == 36, do: UUID.cast(id) == {:ok, id}
  def role_id?(_), do: false

  # Reads for the source.

  # Loading and polling must hash exactly the same rows in the same order.
  @doc """
  Tenant roles among the ids that are UUIDs, as
  `[id, tenant_id, base_role_id, version, digest]` rows.
  """
  @spec tenant_role_rows(map(), [term()]) :: [list()]
  def tenant_role_rows(%{prefix: prefix} = cfg, ids) do
    sql = """
    SELECT r.id::text, r.tenant_id, r.base_role_id::text, coalesce(v.version, 0),
           md5(jsonb_build_array(
             r.id, r.tenant_id, r.base_role_id, r.name, r.description, r.lock_version,
             (SELECT jsonb_agg(p ORDER BY p.id) FROM #{prefix}.permissions p WHERE p.role_id = r.id)
           )::text)
    FROM #{prefix}.roles r
    LEFT JOIN #{prefix}.policy_versions v ON v.partition = 'role:' || r.id
    WHERE NOT r.is_system AND r.id = ANY($1::text[]::uuid[])
    """

    query!(cfg, sql, [Enum.filter(ids, &role_id?/1)]).rows
  end

  @doc "Reads the system counter and a stable digest independent of tenant changes."
  @spec system_version(map()) :: {integer(), String.t()}
  def system_version(cfg) do
    %{rows: [[counter, digest]]} = query!(cfg, system_version_sql(cfg))
    {counter, digest}
  end

  defp system_version_sql(%{prefix: prefix}) do
    """
    WITH system_roles AS (
      SELECT id, name, description, lock_version FROM #{prefix}.roles WHERE is_system
    )
    SELECT coalesce((SELECT version FROM #{prefix}.policy_versions WHERE partition = 'system'), 0),
           md5(jsonb_build_array(
             (SELECT jsonb_agg(r ORDER BY id) FROM system_roles r),
             (SELECT jsonb_agg(p ORDER BY p.id) FROM #{prefix}.permissions p
              JOIN system_roles r ON r.id = p.role_id),
             (SELECT jsonb_agg(t ORDER BY table_schema, table_name) FROM #{prefix}.tracked_tables t),
             (SELECT jsonb_agg(f ORDER BY function_schema, function_name) FROM #{prefix}.tracked_functions f),
             (SELECT jsonb_agg(l ORDER BY table_schema, table_name, name) FROM #{prefix}.relationships l),
             (SELECT jsonb_agg(g ORDER BY function_schema, function_name, role_id) FROM #{prefix}.function_permissions g)
           )::text)
    """
  end

  @doc "The system roles as `[id, name, description]` rows."
  @spec system_roles(map()) :: [list()]
  def system_roles(%{prefix: prefix} = cfg),
    do:
      query!(cfg, "SELECT id::text, name, description FROM #{prefix}.roles WHERE is_system").rows

  @doc "The system role `name` as a list of `[id]` rows: empty when there is none."
  @spec system_role_rows(map(), String.t()) :: [list()]
  def system_role_rows(cfg, name) do
    sql = "SELECT id::text FROM #{cfg.prefix}.roles WHERE is_system AND name=$1"
    query!(cfg, sql, [name]).rows
  end

  @doc """
  Every relationship, in table and name order, as `[table_schema, table_name,
  name, kind, target_schema, target_table, local_columns, remote_columns]` rows.
  """
  @spec relationships(map()) :: [list()]
  def relationships(%{prefix: prefix} = cfg) do
    sql = """
    SELECT table_schema, table_name, name, kind, target_schema, target_table,
           local_columns, remote_columns
    FROM #{prefix}.relationships ORDER BY 1, 2, 3
    """

    query!(cfg, sql).rows
  end

  @doc "Tracked tables as `[schema, name]` rows."
  @spec tracked_tables(map()) :: [list()]
  def tracked_tables(%{prefix: prefix} = cfg) do
    sql = "SELECT table_schema, table_name FROM #{prefix}.tracked_tables ORDER BY 1, 2"
    query!(cfg, sql).rows
  end

  @doc "Tracked functions with the role ids granted execute, as `[schema, name, ids]` rows."
  @spec tracked_functions(map()) :: [list()]
  def tracked_functions(%{prefix: prefix} = cfg) do
    sql = """
    SELECT function_schema, function_name, array_remove(array_agg(role_id::text), NULL)
    FROM #{prefix}.tracked_functions
    LEFT JOIN #{prefix}.function_permissions USING (function_schema, function_name)
    GROUP BY function_schema, function_name
    """

    query!(cfg, sql).rows
  end

  @doc """
  Stored grants of the system partition (`:system`), of one system role
  (`{:system, id}`) or of one tenant role (`id`), as `[role_id, table_schema,
  table_name, operation, columns, filter, check, presets, row_limit,
  allow_aggregations, root_fields, backend_only]` rows.
  """
  @spec permission_rows(map(), :system | {:system, String.t()} | String.t()) :: [list()]
  def permission_rows(cfg, partition) do
    {sql, params} = permissions_sql(cfg, partition)
    query!(cfg, sql, params).rows
  end

  # Keep both reads in one statement snapshot, including inside a host transaction.
  @doc """
  The system version joined to the stored grants of system role `id`, as
  `[counter, digest | grant_columns]` rows (grant columns as in
  `permission_rows/2`, all nil when the role has no grant).
  """
  @spec base_permission_rows(map(), String.t()) :: [list()]
  def base_permission_rows(cfg, id) do
    {grants, params} = permissions_sql(cfg, {:system, id})
    sql = "SELECT v.*, p.* FROM (#{system_version_sql(cfg)}) v LEFT JOIN (#{grants}) p ON true"
    query!(cfg, sql, params).rows
  end

  defp permissions_sql(%{prefix: prefix}, partition) do
    {where, params} = partition_filter(partition)

    sql = """
    SELECT p.role_id::text, p.table_schema, p.table_name, p.operation, p.columns, p.filter::text,
           p."check"::text, p.presets::text, p.row_limit, p.allow_aggregations, p.root_fields, p.backend_only
    FROM #{prefix}.permissions p JOIN #{prefix}.roles r ON r.id = p.role_id
    WHERE #{where} ORDER BY 1, 2, 3, 4
    """

    {sql, params}
  end

  defp partition_filter(:system), do: {"r.is_system", []}

  defp partition_filter({:system, id}) when is_binary(id),
    do: {"r.is_system AND r.id = $1::text::uuid", [id]}

  defp partition_filter(id) when is_binary(id),
    do: {"NOT r.is_system AND r.id = $1::text::uuid", [id]}

  # Tenant role writes.

  @doc "Inserts a tenant role."
  @spec insert_role!(map(), map(), String.t()) :: :ok
  def insert_role!(cfg, role, base_id) do
    sql = """
    INSERT INTO #{cfg.prefix}.roles (id,tenant_id,name,is_system,base_role_id)
    VALUES ($1::text::uuid,$2,$3,false,$4::text::uuid)
    """

    query!(cfg, sql, [role.id, role.tenant_id, role.name, base_id])
    :ok
  end

  @doc "Renames a tenant role and bumps its lock version."
  @spec update_role!(map(), map()) :: :ok
  def update_role!(cfg, role) do
    query!(
      cfg,
      """
      UPDATE #{cfg.prefix}.roles SET name=$2, lock_version=lock_version+1, updated_at=statement_timestamp()
      WHERE id=$1::text::uuid AND NOT is_system
      """,
      [role.id, role.name]
    )

    :ok
  end

  @doc "Removes every permission of a role."
  @spec delete_permissions!(map(), String.t()) :: :ok
  def delete_permissions!(cfg, role_id) do
    query!(cfg, "DELETE FROM #{cfg.prefix}.permissions WHERE role_id=$1::text::uuid", [role_id])
    :ok
  end

  @doc "Removes a tenant role."
  @spec delete_role!(map(), String.t()) :: :ok
  def delete_role!(cfg, role_id) do
    query!(
      cfg,
      "DELETE FROM #{cfg.prefix}.roles WHERE id=$1::text::uuid AND NOT is_system",
      [role_id]
    )

    :ok
  end

  @doc "The role with its permissions as one JSON text, for audit events."
  @spec role_state(map(), String.t()) :: String.t()
  def role_state(cfg, id) do
    sql = """
    SELECT (to_jsonb(r) || jsonb_build_object('permissions',
      (SELECT jsonb_agg(p ORDER BY p.id) FROM #{cfg.prefix}.permissions p WHERE p.role_id=r.id)))::text
    FROM #{cfg.prefix}.roles r WHERE r.id=$1::text::uuid
    """

    %{rows: [[state]]} = query!(cfg, sql, [id])
    state
  end

  @doc """
  Locks a tenant role and returns `[tenant_id, name, base_role_id, lock_version]`
  rows; `tenant` is the `Keyword.fetch/2` result for `:tenant`, which restricts
  the role to that tenant.
  """
  @spec lock_tenant_role(map(), String.t(), {:ok, term()} | :error) :: [list()]
  def lock_tenant_role(cfg, id, tenant) do
    {scope, args} = lock_scope(tenant)

    sql = """
    SELECT tenant_id, name, base_role_id::text, lock_version FROM #{cfg.prefix}.roles
    WHERE id=$1::text::uuid AND NOT is_system #{scope} FOR UPDATE
    """

    query!(cfg, sql, [id | args]).rows
  end

  defp lock_scope(:error), do: {"", []}
  defp lock_scope({:ok, tenant}), do: {"AND tenant_id=$2", [tenant]}

  @doc "Inserts one permission of role `id`."
  @spec insert_permission!(map(), String.t(), map()) :: :ok
  def insert_permission!(
        %{prefix: prefix} = cfg,
        id,
        %{table: {schema, table}, operation: operation} = permission
      ) do
    params = [
      id,
      schema,
      table,
      to_string(operation),
      Map.get(permission, :columns, []),
      permission[:filter],
      permission[:check],
      permission[:presets],
      permission[:row_limit],
      Map.get(permission, :allow_aggregations, false),
      permission[:root_fields],
      Map.get(permission, :backend_only, false),
      permission[:id]
    ]

    query!(
      cfg,
      """
      INSERT INTO #{prefix}.permissions
        (role_id, table_schema, table_name, operation, columns, filter, "check",
         presets, row_limit, allow_aggregations, root_fields, backend_only, id)
      VALUES ($1::text::uuid, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, coalesce($13::text::uuid, gen_random_uuid()))
      """,
      params
    )

    :ok
  end
end
