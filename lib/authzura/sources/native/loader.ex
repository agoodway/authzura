defmodule Authzura.Sources.Native.Loader do
  @moduledoc false

  alias Authzura.Model.{Diagnostic, Permission, Relationship, Snapshot, Table}
  alias Authzura.Sources.Native
  alias Authzura.Sources.Native.{Filter, Version}

  @operations %{
    "select" => :select,
    "insert" => :insert,
    "update" => :update,
    "delete" => :delete
  }
  @kinds %{"object" => :object, "array" => :array}

  @doc false
  def operation(name), do: @operations[name]

  @doc false
  def kind(name), do: @kinds[name]

  @doc "Reads the system partition inside the source transaction."
  @spec read(map()) :: {:ok, map()}
  def read(%{prefix: prefix} = cfg) do
    roles = "SELECT id::text, name FROM #{prefix}.roles WHERE is_system"

    relationships = """
    SELECT table_schema, table_name, name, kind, target_schema, target_table,
           local_columns, remote_columns
    FROM #{prefix}.relationships ORDER BY 1, 2, 3
    """

    {:ok,
     %{
       refs: refs(cfg),
       roles:
         Map.new(Native.query!(cfg, roles).rows, fn [id, name] ->
           {id, %{name: name, system?: true}}
         end),
       relationships: Native.query!(cfg, relationships).rows,
       functions: functions(cfg),
       permissions: permissions(cfg, :system)
     }}
  end

  @doc "Tracked table references in fingerprint order, with or without grants."
  @spec refs(map()) :: [Table.table_ref()]
  def refs(%{prefix: prefix} = cfg) do
    sql = "SELECT table_schema, table_name FROM #{prefix}.tracked_tables ORDER BY 1, 2"
    Enum.map(Native.query!(cfg, sql).rows, &List.to_tuple/1)
  end

  defp functions(%{prefix: prefix} = cfg) do
    sql = """
    SELECT function_schema, function_name, array_remove(array_agg(role_id::text), NULL)
    FROM #{prefix}.tracked_functions
    LEFT JOIN #{prefix}.function_permissions USING (function_schema, function_name)
    GROUP BY function_schema, function_name
    """

    Map.new(Native.query!(cfg, sql).rows, fn [schema, name, ids] ->
      {{schema, name}, MapSet.new(ids)}
    end)
  end

  @doc "Reads stored grants for the system partition or a specific system or tenant role."
  @spec permissions(map(), :system | {:system, String.t()} | String.t()) :: [map()]
  def permissions(cfg, partition) do
    {sql, params} = permissions_sql(cfg, partition)
    Enum.map(Native.query!(cfg, sql, params).rows, &stored_permission/1)
  end

  # Keep both reads in one statement snapshot, including inside a host transaction.
  @doc false
  @spec base_permissions(map(), String.t(), tuple()) ::
          {:ok, [map()]} | {:error, :stale_permissions}
  def base_permissions(cfg, id, {counter, digest}) do
    {grants, params} = permissions_sql(cfg, {:system, id})
    sql = "SELECT v.*, p.* FROM (#{Version.system_sql(cfg)}) v LEFT JOIN (#{grants}) p ON true"

    case Native.query!(cfg, sql, params).rows do
      [[^counter, ^digest, nil | _]] ->
        {:ok, []}

      [[^counter, ^digest | _] | _] = rows ->
        {:ok, Enum.map(rows, fn [_, _ | fields] -> stored_permission(fields) end)}

      _ ->
        {:error, :stale_permissions}
    end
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

  defp stored_permission([
         id,
         schema,
         name,
         op,
         columns,
         filter,
         check,
         presets,
         limit,
         aggregate,
         roots,
         backend
       ]) do
    %{
      role_id: id,
      table: {schema, name},
      operation: Map.fetch!(@operations, op),
      columns: columns,
      filter: decode(filter),
      check: decode(check),
      presets: decode(presets),
      row_limit: limit,
      allow_aggregations: aggregate,
      root_fields: roots,
      backend_only: backend
    }
  end

  # Decoding JSONB directly as floats could silently widen a numeric comparison.
  # Leave unrepresentable decimals as structs, which the operand parser rejects.
  @doc false
  def decode(nil), do: nil

  def decode(json) do
    case Jason.decode(json, floats: :decimals) do
      {:ok, value} -> exact_numbers(value)
      {:error, _} -> :invalid_json
    end
  end

  defp exact_numbers(%Decimal{} = decimal) do
    float = Decimal.to_float(decimal)
    if Decimal.equal?(decimal, Decimal.from_float(float)), do: float, else: decimal
  rescue
    ArithmeticError -> decimal
    ArgumentError -> decimal
  end

  defp exact_numbers(map) when is_map(map),
    do: Map.new(map, fn {k, v} -> {k, exact_numbers(v)} end)

  defp exact_numbers(values) when is_list(values), do: Enum.map(values, &exact_numbers/1)
  defp exact_numbers(value), do: value

  @doc "Translates stored system policy against the corresponding introspected tables."
  @spec snapshot(map(), map(), map(), term()) :: Snapshot.t()
  def snapshot(%{adapter: adapter}, raw, tables, version) do
    {tables, issues} = Enum.reduce(raw.relationships, {tables, []}, &relationship/2)
    ctx = %{tables: tables, adapter: adapter}
    {grants, errors} = raw.permissions |> Enum.map(&grant(&1, ctx)) |> Enum.unzip()

    %Snapshot{
      roles: raw.roles,
      tables: tables,
      functions: raw.functions,
      permissions: Map.new(grants),
      diagnostics: Enum.reverse(issues) ++ List.flatten(errors),
      version: version
    }
  end

  defp relationship(
         [schema, table, name, kind, target_schema, target_name, local, remote],
         {tables, issues}
       ) do
    ref = {schema, table}
    target = {target_schema, target_name}
    mapping = Enum.zip(local, remote)

    with {:ok, source} <- Table.fetch(tables, ref),
         {:ok, dest} <- Table.fetch(tables, target),
         false <- Map.has_key?(source.columns, name),
         :ok <- Relationship.check_mapping(mapping, source, dest) do
      rel = %Relationship{
        name: name,
        kind: Map.fetch!(@kinds, kind),
        target: target,
        mapping: mapping
      }

      {put_in(tables[ref].relationships[name], rel), issues}
    else
      true -> {tables, [issue(ref, name, :conflicting_field) | issues]}
      {:error, reason} -> {tables, [issue(ref, name, reason) | issues]}
    end
  end

  defp issue(ref, name, reason),
    do: %Diagnostic{table: ref, path: ["relationships", name], reason: reason, severity: :deny}

  @doc false
  @spec diagnostics(map(), list(), :deny | :warning) :: [Diagnostic.t()]
  def diagnostics(row, errors, severity) do
    for {path, reason} <- errors do
      %Diagnostic{
        severity: severity,
        role: row[:role_id],
        table: row.table,
        operation: row.operation,
        path: path,
        reason: reason
      }
    end
  end

  defp grant(%{role_id: role, table: ref, operation: op} = row, ctx) do
    base = %Permission{role: role, table: ref, operation: op}
    key = {role, ref, op}

    case parse(row, base, ctx) do
      {:ok, permission} ->
        {{key, permission}, []}

      {:error, errors} ->
        diagnostics = diagnostics(row, errors, :deny)
        {{key, %{base | status: {:denied, diagnostics}}}, diagnostics}
    end
  end

  defp parse(%{table: ref}, _base, %{tables: tables}) when not is_map_key(tables, ref),
    do: {:error, [{[], {:unknown_table, ref}}]}

  defp parse(row, base, ctx) do
    table = Map.fetch!(ctx.tables, row.table)
    ctx = Map.put(ctx, :table, table)

    with {:ok, [columns: columns]} <- Permission.columns(row.columns, table),
         {:ok, roots} <- root_fields(row.root_fields),
         {:ok, filter} <- predicate(:filter, row.filter, row.operation, ctx),
         {:ok, check} <- predicate(:check, row.check, row.operation, ctx),
         {:ok, presets} <- presets(row.presets, ctx) do
      {:ok,
       %{
         base
         | columns: columns,
           filter: filter,
           check: check,
           presets: presets,
           limit: row.row_limit,
           allow_aggregations: row.allow_aggregations,
           root_fields: roots,
           backend_only: row.backend_only
       }}
    end
  end

  @doc "Decodes stored root field names without creating atoms."
  @spec root_fields(term()) :: {:ok, :all | [Permission.root_field()]} | {:error, list()}
  def root_fields(names) do
    case Permission.root_fields(names) do
      {:ok, [root_fields: fields]} ->
        {:ok, fields}

      {:error, errors} ->
        {:error, Enum.map(errors, fn {_, reason} -> {["root_fields"], reason} end)}
    end
  end

  defp predicate(:filter, nil, :insert, _ctx), do: {:ok, nil}
  defp predicate(:filter, nil, _op, _ctx), do: {:error, [{["filter"], :missing_filter}]}
  defp predicate(:check, nil, :insert, _ctx), do: {:error, [{["check"], :missing_check}]}
  defp predicate(:check, nil, _op, _ctx), do: {:ok, nil}

  defp predicate(field, json, _op, ctx),
    do: json |> Filter.parse(:system, ctx) |> Filter.at_field(Atom.to_string(field))

  defp presets(nil, _ctx), do: {:ok, %{}}
  defp presets(json, ctx), do: json |> Filter.parse_presets(ctx) |> Filter.at_field("presets")
end
