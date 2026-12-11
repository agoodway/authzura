defmodule Authzura.Native.Migration.Runner do
  @moduledoc false

  alias Authzura.Adapters.Postgres
  alias Authzura.DiagnosticFormat
  alias Authzura.Migration.{Error, Steps}
  alias Authzura.Model.Permission
  alias Authzura.Sources.Native
  alias Authzura.Sources.Native.Loader
  alias Authzura.Validator
  alias DBConnection.EncodeError
  alias Jason.EncodeError, as: JsonEncodeError
  alias Postgrex.Error, as: PostgresError

  @permission_fields ~w(id columns filter check presets row_limit allow_aggregations root_fields backend_only)a
  @defaults %{
    "columns" => [],
    "filter" => nil,
    "check" => nil,
    "presets" => nil,
    "row_limit" => nil,
    "allow_aggregations" => false,
    "root_fields" => nil,
    "backend_only" => false
  }
  @role_defaults %{"description" => nil, "lock_version" => 1}

  @doc "Checks a complete transition, then applies it on the migration connection."
  @spec run(module(), list(), :up | :down) :: :ok
  @spec run(module(), list(), :up | :down, keyword()) :: :ok
  def run(repo, steps, direction, opts \\ []) do
    unless repo.in_transaction?(), do: refuse(:no_transaction)
    source = source_options(repo, opts)
    cfg = Native.config(source)
    changes = steps |> Enum.map(&parse/1) |> Steps.orient(direction)
    unless Enum.uniq_by(changes, & &1.address) == changes, do: refuse(:invalid_step)

    %{rows: [[previous]]} =
      Native.query!(cfg, "SELECT current_setting('authzura.system_write',true)")

    Native.query!(cfg, "SET LOCAL authzura.system_write = 'on'")
    lock_roles(cfg, changes)
    checked = Enum.map(changes, &compare(cfg, &1))
    Enum.each(checked, &apply_step(cfg, &1))
    :ok = validate(source)
    Native.query!(cfg, "SELECT set_config('authzura.system_write',$1,true)", [previous || "off"])
    :ok
  rescue
    _ in [PostgresError, EncodeError, JsonEncodeError] -> refuse(:invalid_value)
  end

  defp parse({address, opts}) when is_list(opts) do
    with true <- Keyword.keyword?(opts) and Enum.sort(Keyword.keys(opts)) == [:from, :to],
         {:ok, from, to} <- Steps.sides(address, opts) do
      %{address: address, from: normalize(address, from), to: normalize(address, to)}
    else
      {:error, error} -> raise error
      _ -> refuse(:invalid_step)
    end
  end

  defp parse(_), do: refuse(:invalid_step)

  defp normalize(_, :absent), do: :absent

  defp normalize({:role, _}, %{"id" => id} = value) do
    unless Native.role_id?(id), do: refuse(:invalid_value)

    for key <- ~w(inserted_at updated_at),
        Map.has_key?(value, key),
        not is_binary(value[key]),
        do: refuse(:invalid_value)

    value
    |> fields(~w(id description lock_version inserted_at updated_at))
    |> defaults(@role_defaults)
  end

  defp normalize({:role, _}, _), do: refuse(:invalid_value)

  defp normalize({:permission, _, _, _}, value) when is_map(value) do
    if Map.has_key?(value, "id") and not Native.role_id?(value["id"]), do: refuse(:invalid_value)
    value |> fields(Enum.map(@permission_fields, &Atom.to_string/1)) |> defaults(@defaults)
  end

  defp normalize({:relationship, _, _, _}, value),
    do: fields(value, ~w(target_schema target_table local_columns remote_columns))

  defp normalize(_, value), do: fields(value, [])
  defp defaults(value, defaults), do: Map.merge(defaults, value)

  defp fields(value, keys) when is_map(value) do
    if Map.keys(value) -- keys == [], do: value, else: refuse(:invalid_value)
  end

  defp fields(_, _), do: refuse(:invalid_value)

  defp lock_roles(cfg, changes) do
    names =
      Enum.flat_map(changes, fn
        %{address: {:role, name}} -> [name]
        %{address: {:permission, name, _, _}} -> [name]
        %{address: {:function_permission, _, name}} -> [name]
        _ -> []
      end)

    Native.query!(
      cfg,
      "SELECT id FROM #{cfg.prefix}.roles WHERE is_system AND name=ANY($1) ORDER BY id FOR UPDATE",
      [names]
    )
  end

  defp compare(cfg, %{address: address, from: from} = step) do
    current = read(cfg, address, " FOR UPDATE")
    # Compare policy, including the system role UUID. Local row identifiers
    # and timestamps travel with drops for restoration but vary by install.
    generated =
      case address do
        {:role, _} -> ~w(inserted_at updated_at)
        {:permission, _, _, _} -> ["id"]
        _ -> []
      end

    ensure!(Steps.check_from(address, policy(from, generated), policy(current, generated)))
    %{step | from: current, to: preserve(step.to, current, generated)}
  end

  defp policy(:absent, _), do: :absent
  defp policy(value, keys), do: Map.drop(value, keys)

  defp preserve(value, current, keys) when is_map(value) and is_map(current),
    do: Map.merge(value, Map.take(current, keys))

  defp preserve(value, _, _), do: value

  @doc "Returns a stored system policy value for the migration generator."
  @spec fetch(module(), tuple()) :: map() | :absent
  @spec fetch(module(), tuple(), keyword()) :: map() | :absent
  def fetch(repo, address, opts \\ []),
    do: repo |> source_options(opts) |> Native.config() |> read(address, "")

  defp read(cfg, address, lock) do
    {table, where, params, implied} = location(cfg, address)
    sql = "SELECT to_jsonb(t)::text FROM #{cfg.prefix}.#{table} t WHERE #{where}#{lock}"

    case Native.query!(cfg, sql, params).rows do
      [] -> :absent
      [[raw]] -> raw |> Loader.decode() |> Map.drop(implied)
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

  defp location(_cfg, _), do: refuse(:invalid_step)

  defp apply_step(_, %{from: same, to: same}), do: :ok

  defp apply_step(cfg, %{address: address, to: :absent}) do
    ensure!(Steps.dependents(address, blockers(cfg, address)))
    remove(cfg, address)
  end

  defp apply_step(cfg, %{address: {:role, name}, from: old, to: value}) do
    if old != :absent and old["id"] != value["id"], do: refuse(:invalid_value)

    sql =
      if old == :absent do
        """
        INSERT INTO #{cfg.prefix}.roles (name,id,is_system,description,lock_version,inserted_at,updated_at)
        VALUES ($1,$2::text::uuid,true,$3,$4,coalesce($5::text::timestamptz,now()),coalesce($6::text::timestamptz,now()))
        """
      else
        """
        UPDATE #{cfg.prefix}.roles SET description=$3,lock_version=$4,inserted_at=$5::text::timestamptz,
          updated_at=$6::text::timestamptz WHERE name=$1 AND is_system AND id=$2::text::uuid
        """
      end

    Native.query!(cfg, sql, [
      name,
      value["id"],
      value["description"],
      value["lock_version"],
      value["inserted_at"],
      value["updated_at"]
    ])
  end

  defp apply_step(cfg, %{address: address, from: old, to: value}) do
    if old != :absent, do: remove(cfg, address)
    insert(cfg, address, value)
  end

  defp remove(cfg, address) do
    {table, where, params, _} = location(cfg, address)
    Native.query!(cfg, "DELETE FROM #{cfg.prefix}.#{table} WHERE #{where}", params)
  end

  defp insert(cfg, {:tracked_table, {schema, name}}, _),
    do:
      Native.query!(cfg, "INSERT INTO #{cfg.prefix}.tracked_tables VALUES ($1,$2)", [schema, name])

  defp insert(cfg, {:tracked_function, {schema, name}}, _),
    do:
      Native.query!(cfg, "INSERT INTO #{cfg.prefix}.tracked_functions VALUES ($1,$2)", [
        schema,
        name
      ])

  defp insert(cfg, {:function_permission, {schema, name}, role}, _),
    do:
      Native.query!(
        cfg,
        "INSERT INTO #{cfg.prefix}.function_permissions (function_schema,function_name,role_id) VALUES ($1,$2,$3::text::uuid)",
        [schema, name, role_id(cfg, role)]
      )

  defp insert(cfg, {:relationship, {schema, table}, kind, name}, value) do
    Native.query!(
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
  end

  defp insert(cfg, {:permission, role, ref, op}, value) do
    fields = Map.new(@permission_fields, &{&1, value[Atom.to_string(&1)]})

    Native.insert_permission!(
      cfg,
      role_id(cfg, role),
      Map.merge(fields, %{table: ref, operation: op})
    )
  end

  defp role_id(cfg, role) do
    case read(cfg, {:role, role}, "") do
      %{"id" => id} -> id
      :absent -> refuse(:missing_parent)
    end
  end

  @doc "Lists system dependents that can be included in an explicit drop."
  @spec dependents(module(), tuple()) :: [tuple()]
  @spec dependents(module(), tuple(), keyword()) :: [tuple()]
  def dependents(repo, address, opts \\ []) do
    repo
    |> source_options(opts)
    |> Native.config()
    |> dependencies(address)
    |> Enum.filter(&is_tuple/1)
  end

  defp source_options(repo, opts), do: [repo: repo] ++ Keyword.validate!(opts, [:prefix])

  defp blockers(cfg, address) do
    cfg |> dependencies(address) |> Enum.map(&category/1) |> Enum.uniq()
  end

  defp category(address) when is_tuple(address), do: Atom.to_string(elem(address, 0))
  defp category(key), do: key

  defp dependencies(cfg, {:role, name}) do
    sql = """
    SELECT EXISTS (SELECT FROM #{cfg.prefix}.user_roles WHERE role_id=r.id),
           EXISTS (SELECT FROM #{cfg.prefix}.roles WHERE base_role_id=r.id)
    FROM #{cfg.prefix}.roles r WHERE is_system AND name=$1
    """

    blocked =
      case Native.query!(cfg, sql, [name]).rows do
        [[false, false]] -> []
        [] -> []
        _ -> ["assignments or tenant roles"]
      end

    blocked ++
      permissions(cfg, "r.name=$1 AND r.is_system", [name]) ++ functions(cfg, "r.name=$1", [name])
  end

  defp dependencies(cfg, {:tracked_table, {schema, table}}) do
    sql = """
    SELECT table_schema,table_name,kind,name FROM #{cfg.prefix}.relationships
    WHERE (table_schema=$1 AND table_name=$2) OR (target_schema=$1 AND target_table=$2)
    ORDER BY 1,2,3,4
    """

    params = [schema, table]

    relationships =
      for [s, t, kind, name] <- Native.query!(cfg, sql, params).rows,
          do: {:relationship, {s, t}, Loader.kind(kind), name}

    permissions(cfg, "p.table_schema=$1 AND p.table_name=$2", params) ++ relationships
  end

  defp dependencies(cfg, {:tracked_function, {schema, name}}),
    do: functions(cfg, "p.function_schema=$1 AND p.function_name=$2", [schema, name])

  defp dependencies(_, _), do: []

  defp permissions(cfg, where, params) do
    sql = """
    SELECT CASE WHEN r.is_system THEN r.name END, table_schema, table_name, operation
    FROM #{cfg.prefix}.permissions p JOIN #{cfg.prefix}.roles r ON r.id=p.role_id
    WHERE #{where} ORDER BY 1,2,3,4
    """

    Enum.map(Native.query!(cfg, sql, params).rows, fn
      [nil, _, _, _] -> "tenant permissions"
      [role, s, t, operation] -> {:permission, role, {s, t}, Loader.operation(operation)}
    end)
  end

  defp functions(cfg, where, params) do
    sql = """
    SELECT function_schema,function_name,r.name FROM #{cfg.prefix}.function_permissions p
    JOIN #{cfg.prefix}.roles r ON r.id=p.role_id WHERE #{where} ORDER BY 1,2,3
    """

    for [s, f, role] <- Native.query!(cfg, sql, params).rows,
        do: {:function_permission, {s, f}, role}
  end

  defp validate(source) do
    with {:ok, snapshot} <- Native.load_current_transaction(source),
         validated = Validator.validate(snapshot, Postgres),
         :ok <- DiagnosticFormat.denied(validated.diagnostics),
         true <- Enum.all?(validated.permissions, &allowed?/1) do
      :ok
    else
      false -> refuse(:denied)
      {:denied, _} -> refuse(:denied)
      _ -> refuse(:validation)
    end
  end

  defp allowed?({_, %Permission{status: status}}), do: status == :ok

  defp ensure!(:ok), do: :ok
  defp ensure!({:error, error}), do: raise(error)
  defp refuse(kind), do: raise(Error, kind: kind, message: "native migration refused (#{kind})")
end
