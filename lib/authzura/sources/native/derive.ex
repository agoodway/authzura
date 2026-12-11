defmodule Authzura.Sources.Native.Derive do
  @moduledoc """
  Narrows the current system grants to the operations listed by a tenant.
  Base predicates remain trusted. Tenant predicates are separate ASTs so
  every consumer can evaluate them inside the base visibility fence.
  """

  alias Authzura.Model.{Diagnostic, Permission, RoleOverlay, Snapshot, Table}
  alias Authzura.Sources.Native.{Filter, Loader}
  alias Authzura.Validator

  @doc "Derives one role from stored rows without consulting a cache."
  @spec effective(map(), Snapshot.t(), map()) :: RoleOverlay.t()
  def effective(
        %{id: id, tenant_id: tenant, base_role_id: base, permissions: rows, version: version},
        %Snapshot{} = snapshot,
        ctx
      ) do
    name = base_name(snapshot.roles[base])

    overlay = %RoleOverlay{
      role_id: id,
      tenant: tenant,
      base_id: base,
      base_name: name,
      version: version
    }

    rows
    |> Enum.reduce(overlay, &grant(&1, &2, snapshot, ctx))
    |> Map.update!(:diagnostics, &Enum.reverse/1)
  end

  @doc "Checks derived permissions against the same system tables used for derivation."
  @spec validate(RoleOverlay.t(), Snapshot.t(), module()) :: RoleOverlay.t()
  def validate(%RoleOverlay{} = role, %Snapshot{tables: tables}, adapter) do
    {permissions, issues} = Validator.validate_permissions(role.permissions, tables, adapter)
    %{role | permissions: permissions, diagnostics: role.diagnostics ++ issues}
  end

  defp base_name(%{name: name, system?: true}) when is_binary(name), do: name
  defp base_name(_missing), do: ""

  defp grant(
         %{table: ref, operation: op} = row,
         %RoleOverlay{role_id: id} = overlay,
         snapshot,
         ctx
       ) do
    key = {id, ref, op}

    case derive(row, overlay, snapshot, ctx) do
      {:ok, permission} ->
        put_in(overlay.permissions[key], permission)

      {:error, errors} ->
        issues = Loader.diagnostics(Map.put(row, :role_id, id), errors, :deny)
        permission = %Permission{role: id, table: ref, operation: op, status: {:denied, issues}}

        %{
          overlay
          | permissions: Map.put(overlay.permissions, key, permission),
            diagnostics: Enum.reverse(issues, overlay.diagnostics)
        }
    end
  end

  defp derive(_row, %RoleOverlay{base_name: ""}, _, _), do: error(:not_in_base)

  defp derive(row, %RoleOverlay{base_id: id, role_id: role}, snapshot, ctx) do
    with {:ok, base, select, parse_ctx} <- context(row, id, snapshot, ctx),
         :ok <- valid_row(row),
         {:ok, roots} <- Loader.root_fields(row[:root_fields]),
         {:ok, filter} <- predicate(:filter, row, parse_ctx),
         {:ok, check} <- predicate(:check, row, parse_ctx) do
      {:ok,
       %{
         base
         | role: role,
           columns: intersect(base.columns, Map.get(row, :columns, [])),
           column_set: nil,
           root_fields: intersect(base.root_fields, roots),
           allow_aggregations: base.allow_aggregations and row[:allow_aggregations] == true,
           limit: limit(base.limit, row[:row_limit]),
           fenced_filter: filter,
           fenced_check: check,
           fence_guard: if(row.operation != :select, do: select.filter)
       }}
    end
  end

  defp context(
         %{table: ref, operation: op},
         id,
         %Snapshot{permissions: grants, tables: tables},
         ctx
       ) do
    with %Permission{status: :ok} = base <- grants[{id, ref, op}],
         %Table{} = table <- tables[ref],
         {:ok, select} <- select_grant(grants[{id, ref, :select}], op) do
      parse_ctx = %{
        table: table,
        tables: tables,
        adapter: ctx.adapter,
        session_variables: MapSet.new(ctx.session_variables),
        allowed_columns: MapSet.new(select.columns)
      }

      {:ok, base, select, parse_ctx}
    else
      {:error, _} = error -> error
      _ -> error(:not_in_base)
    end
  end

  defp select_grant(%Permission{status: :ok, backend_only: backend, filter: filter} = select, op)
       when not is_nil(filter) and (op == :select or not backend),
       do: {:ok, select}

  defp select_grant(_, _), do: error(:write_requires_base_select)

  defp valid_row(row) do
    columns = Map.get(row, :columns, [])

    cond do
      not is_nil(row[:presets]) ->
        error(:tenant_presets_not_allowed)

      row[:backend_only] not in [nil, false] ->
        error(:tenant_backend_only_not_allowed)

      not is_list(columns) or not Enum.all?(columns, &is_binary/1) or "*" in columns ->
        error(:invalid_columns)

      row[:allow_aggregations] not in [true, false, nil] ->
        error(:invalid_aggregations)

      not valid_limit?(row[:row_limit]) ->
        error(:invalid_limit)

      true ->
        operation_fields(row, columns)
    end
  end

  defp operation_fields(%{operation: :select}, _), do: :ok
  defp operation_fields(%{operation: :delete}, [_ | _]), do: error(:invalid_columns)

  defp operation_fields(row, _) do
    if is_nil(row[:row_limit]) and is_nil(row[:root_fields]) and row[:allow_aggregations] != true,
      do: :ok,
      else: error(:invalid_operation_fields)
  end

  defp valid_limit?(n), do: is_nil(n) or (is_integer(n) and n in 0..2_147_483_647)

  defp predicate(field, row, ctx) do
    case {field, row.operation, row[field]} do
      {:filter, :insert, value} -> absent(value)
      {:check, op, value} when op in [:select, :delete] -> absent(value)
      {:filter, :select, nil} -> {:ok, nil}
      # A write must still enforce the select guard even without a tenant condition.
      {_, _, nil} -> {:ok, {:and, []}}
      {_, _, json} -> parse(field, json, ctx)
    end
  end

  defp absent(nil), do: {:ok, nil}
  defp absent(_), do: error(:invalid_expression)

  defp parse(field, json, ctx) do
    json |> Filter.parse(:tenant, ctx) |> Filter.at_field(Atom.to_string(field))
  end

  defp error(reason), do: {:error, [{[], reason}]}

  defp intersect(:all, roots), do: roots
  defp intersect(roots, :all), do: roots

  defp intersect(base, requested) do
    allowed = MapSet.new(base)
    requested |> Enum.uniq() |> Enum.filter(&MapSet.member?(allowed, &1))
  end

  defp limit(nil, requested), do: requested
  defp limit(base, nil), do: base
  defp limit(base, requested), do: min(base, requested)

  @doc "Copies only restrictions that the tenant parser accepts, reporting removals."
  @spec strip_to_tenant_rules([map()], Snapshot.t(), map()) :: {[map()], [Diagnostic.t()]}
  def strip_to_tenant_rules(rows, %Snapshot{} = snapshot, ctx) do
    {copies, issues} = Enum.map_reduce(rows, [], &copy(&1, &2, snapshot, ctx))
    {Enum.reject(copies, &is_nil/1), Enum.reverse(issues)}
  end

  defp copy(row, issues, snapshot, ctx) do
    case context(row, row.role_id, snapshot, ctx) do
      {:ok, _base, _select, parse_ctx} ->
        copy = Map.drop(row, [:role_id, :backend_only, :presets])
        fields = [:filter, :check]
        Enum.reduce(fields, {copy, issues}, &copy_field(&1, &2, parse_ctx))

      {:error, errors} ->
        {nil, Enum.reverse(Loader.diagnostics(row, errors, :warning), issues)}
    end
  end

  defp copy_field(field, {row, issues}, ctx) do
    case predicate(field, row, ctx) do
      {:ok, _ast} ->
        {row, issues}

      {:error, errors} ->
        replacement = retain_conjuncts(row[field], ctx)

        {Map.put(row, field, replacement),
         Enum.reverse(Loader.diagnostics(row, errors, :warning), issues)}
    end
  end

  # Only AND children can be removed independently without narrowing a copy.
  # The actual permission still retains every original base predicate.
  defp retain_conjuncts(%{"v" => 1, "where" => %{"and" => children}}, ctx)
       when is_list(children) do
    doc = %{"v" => 1, "where" => %{"and" => Enum.flat_map(children, &conjuncts(&1, ctx))}}

    case Filter.parse(doc, :tenant, ctx) do
      {:ok, _} -> doc
      {:error, _} -> nil
    end
  end

  defp retain_conjuncts(_, _), do: nil

  defp conjuncts(%{"and" => children}, ctx) when is_list(children),
    do: Enum.flat_map(children, &conjuncts(&1, ctx))

  defp conjuncts(expr, ctx) do
    case Filter.parse(%{"v" => 1, "where" => expr}, :tenant, ctx) do
      {:ok, _} -> [expr]
      {:error, _} -> []
    end
  end
end
