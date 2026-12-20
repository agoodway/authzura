defmodule Authzura.Native.Policy.Rows do
  @moduledoc false
  # The stored system rows a native migration step reads, writes and checks
  # for dependents. An address (`{:role, name}`, `{:tracked_table, ref}` and
  # so on) names one row. `cfg` is `Authzura.Sources.Native.config/1`.

  alias Authzura.Native.Policy
  alias Authzura.Source

  @doc "Takes the policy write guard for the transaction and returns its previous setting."
  @spec allow_system_writes(map()) :: String.t() | nil
  def allow_system_writes(cfg) do
    %{rows: [[previous]]} =
      Policy.query!(cfg, "SELECT current_setting('authzura.system_write',true)")

    Policy.query!(cfg, "SET LOCAL authzura.system_write = 'on'")
    previous
  end

  @doc "Restores the policy write guard setting returned by `allow_system_writes/1`."
  @spec restore_system_writes(map(), String.t() | nil) :: :ok
  def restore_system_writes(cfg, previous) do
    Policy.query!(cfg, "SELECT set_config('authzura.system_write',$1,true)", [previous || "off"])
    :ok
  end

  @doc "Locks the named system roles in id order and returns the id of each, by name."
  @spec lock_system_roles(map(), [String.t()]) :: %{String.t() => String.t()}
  def lock_system_roles(cfg, names) do
    %{rows: rows} =
      Policy.query!(
        cfg,
        "SELECT name, id::text FROM #{cfg.prefix}.roles WHERE is_system AND name=ANY($1) ORDER BY id FOR UPDATE",
        [names]
      )

    Map.new(rows, fn [name, id] -> {name, id} end)
  end

  @doc """
  The stored row of `address` as JSON text with the columns that identify it,
  or `:absent`; `:invalid_address` for an address that names no stored row.
  `lock` is `:none` or `:for_update`.
  """
  @spec step_row(map(), tuple(), :none | :for_update) ::
          {String.t(), [String.t()]} | :absent | :invalid_address
  def step_row(cfg, address, lock) do
    with {table, where, params, implied} <- location(cfg, address) do
      sql =
        "SELECT to_jsonb(t)::text FROM #{cfg.prefix}.#{table} t WHERE #{where}#{lock_clause(lock)}"

      case Policy.query!(cfg, sql, params).rows do
        [] -> :absent
        [[raw]] -> {raw, implied}
      end
    end
  end

  @doc """
  The text `jsonb` gives back for `value`, whose numbers it may rewrite, read
  without storing it.
  """
  @spec as_jsonb(module(), term()) :: {:ok, String.t()} | {:error, term()}
  def as_jsonb(repo, value) do
    with {:ok, %{rows: [[json]]}} <-
           repo.query("SELECT $1::jsonb::text", [value], Source.quiet([])),
         do: {:ok, json}
  end

  defp lock_clause(:none), do: ""
  defp lock_clause(:for_update), do: " FOR UPDATE"

  @doc "Deletes the stored row of `address`; `:invalid_address` for an address that names none."
  @spec delete_step(map(), tuple()) :: :ok | :invalid_address
  def delete_step(cfg, address) do
    with {table, where, params, _implied} <- location(cfg, address) do
      Policy.query!(cfg, "DELETE FROM #{cfg.prefix}.#{table} WHERE #{where}", params)
      :ok
    end
  end

  defp location(_cfg, {:role, name}) when is_binary(name),
    do:
      {"roles", "is_system AND name=$1", [name],
       ~w(name tenant_id base_role_id base_is_system is_system)}

  defp location(_cfg, {:tracked_table, {schema, table}}),
    do:
      {"tracked_tables", "table_schema=$1 AND table_name=$2", [schema, table],
       ~w(table_schema table_name)}

  defp location(_cfg, {:tracked_function, {schema, name}}),
    do:
      {"tracked_functions", "function_schema=$1 AND function_name=$2", [schema, name],
       ~w(function_schema function_name)}

  defp location(cfg, {:permission, role, {schema, table}, op})
       when op in [:select, :insert, :update, :delete],
       do:
         {"permissions",
          "table_schema=$1 AND table_name=$2 AND operation=$3 AND role_id=(SELECT id FROM #{cfg.prefix}.roles WHERE is_system AND name=$4)",
          [schema, table, to_string(op), role], ~w(role_id table_schema table_name operation)}

  defp location(_cfg, {:relationship, {schema, table}, kind, name})
       when kind in [:object, :array],
       do:
         {"relationships", "table_schema=$1 AND table_name=$2 AND kind=$3 AND name=$4",
          [schema, table, to_string(kind), name], ~w(table_schema table_name kind name)}

  defp location(cfg, {:function_permission, {schema, name}, role}),
    do:
      {"function_permissions",
       "function_schema=$1 AND function_name=$2 AND role_id=(SELECT id FROM #{cfg.prefix}.roles WHERE is_system AND name=$3)",
       [schema, name, role], ~w(function_schema function_name role_id role_is_system)}

  defp location(_cfg, _), do: :invalid_address

  @doc "Inserts a system role."
  @spec insert_system_role!(map(), String.t(), map()) :: :ok
  def insert_system_role!(cfg, name, value) do
    sql = """
    INSERT INTO #{cfg.prefix}.roles (name,id,is_system,description,lock_version,inserted_at,updated_at)
    VALUES ($1,$2::text::uuid,true,$3,$4,coalesce($5::text::timestamptz,now()),coalesce($6::text::timestamptz,now()))
    """

    system_role!(cfg, sql, name, value)
  end

  @doc "Updates a system role."
  @spec update_system_role!(map(), String.t(), map()) :: :ok
  def update_system_role!(cfg, name, value) do
    sql = """
    UPDATE #{cfg.prefix}.roles SET description=$3,lock_version=$4,inserted_at=$5::text::timestamptz,
      updated_at=$6::text::timestamptz WHERE name=$1 AND is_system AND id=$2::text::uuid
    """

    system_role!(cfg, sql, name, value)
  end

  defp system_role!(cfg, sql, name, value) do
    Policy.query!(cfg, sql, [
      name,
      value["id"],
      value["description"],
      value["lock_version"],
      value["inserted_at"],
      value["updated_at"]
    ])

    :ok
  end

  @doc "Tracks a table."
  @spec insert_tracked_table!(map(), String.t(), String.t()) :: :ok
  def insert_tracked_table!(cfg, schema, name) do
    Policy.query!(cfg, "INSERT INTO #{cfg.prefix}.tracked_tables VALUES ($1,$2)", [schema, name])
    :ok
  end

  @doc "Tracks a function."
  @spec insert_tracked_function!(map(), String.t(), String.t()) :: :ok
  def insert_tracked_function!(cfg, schema, name) do
    Policy.query!(cfg, "INSERT INTO #{cfg.prefix}.tracked_functions VALUES ($1,$2)", [
      schema,
      name
    ])

    :ok
  end

  @doc "Grants a role execute on a tracked function."
  @spec insert_function_permission!(map(), String.t(), String.t(), String.t()) :: :ok
  def insert_function_permission!(cfg, schema, name, role_id) do
    Policy.query!(
      cfg,
      "INSERT INTO #{cfg.prefix}.function_permissions (function_schema,function_name,role_id) VALUES ($1,$2,$3::text::uuid)",
      [schema, name, role_id]
    )

    :ok
  end

  @doc "Inserts a relationship of `kind` named `name` on a table."
  @spec insert_relationship!(map(), {String.t(), String.t()}, atom(), String.t(), map()) :: :ok
  def insert_relationship!(cfg, {schema, table}, kind, name, value) do
    Policy.query!(
      cfg,
      "INSERT INTO #{cfg.prefix}.relationships VALUES ($1,$2,$3,$4,$5,$6,$7,$8)",
      [
        schema,
        table,
        name,
        to_string(kind),
        value["target_schema"],
        value["target_table"],
        value["local_columns"],
        value["remote_columns"]
      ]
    )

    :ok
  end

  # Dependents that block removing a stored row.

  @doc "Whether assignments or tenant roles refer to the system role `name`."
  @spec role_referenced?(map(), String.t()) :: boolean()
  def role_referenced?(cfg, name) do
    sql = """
    SELECT EXISTS (SELECT FROM #{cfg.prefix}.user_roles WHERE role_id=r.id),
           EXISTS (SELECT FROM #{cfg.prefix}.roles WHERE base_role_id=r.id)
    FROM #{cfg.prefix}.roles r WHERE is_system AND name=$1
    """

    case Policy.query!(cfg, sql, [name]).rows do
      [[false, false]] -> false
      [] -> false
      _ -> true
    end
  end

  @doc "Relationships from or to a table, as `[table_schema, table_name, kind, name]` rows."
  @spec table_relationships(map(), String.t(), String.t()) :: [list()]
  def table_relationships(cfg, schema, table) do
    sql = """
    SELECT table_schema,table_name,kind,name FROM #{cfg.prefix}.relationships
    WHERE (table_schema=$1 AND table_name=$2) OR (target_schema=$1 AND target_table=$2)
    ORDER BY 1,2,3,4
    """

    Policy.query!(cfg, sql, [schema, table]).rows
  end

  @doc "Permissions of the system role `name`, as `[role, schema, table, operation]` rows."
  @spec role_permissions(map(), String.t()) :: [list()]
  def role_permissions(cfg, name),
    do: dependent_permissions(cfg, "r.name=$1 AND r.is_system", [name])

  @doc "Permissions on a table, as `[role, schema, table, operation]` rows; role is nil for tenants."
  @spec table_permissions(map(), String.t(), String.t()) :: [list()]
  def table_permissions(cfg, schema, table),
    do: dependent_permissions(cfg, "p.table_schema=$1 AND p.table_name=$2", [schema, table])

  defp dependent_permissions(cfg, where, params) do
    sql = """
    SELECT CASE WHEN r.is_system THEN r.name END, table_schema, table_name, operation
    FROM #{cfg.prefix}.permissions p JOIN #{cfg.prefix}.roles r ON r.id=p.role_id
    WHERE #{where} ORDER BY 1,2,3,4
    """

    Policy.query!(cfg, sql, params).rows
  end

  @doc "Function grants of the system role `name`, as `[schema, function, role]` rows."
  @spec role_function_grants(map(), String.t()) :: [list()]
  def role_function_grants(cfg, name), do: dependent_functions(cfg, "r.name=$1", [name])

  @doc "Grants on a tracked function, as `[schema, function, role]` rows."
  @spec function_grants(map(), String.t(), String.t()) :: [list()]
  def function_grants(cfg, schema, name),
    do: dependent_functions(cfg, "p.function_schema=$1 AND p.function_name=$2", [schema, name])

  defp dependent_functions(cfg, where, params) do
    sql = """
    SELECT function_schema,function_name,r.name FROM #{cfg.prefix}.function_permissions p
    JOIN #{cfg.prefix}.roles r ON r.id=p.role_id WHERE #{where} ORDER BY 1,2,3
    """

    Policy.query!(cfg, sql, params).rows
  end
end
