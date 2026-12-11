defmodule Authzura.Validator do
  @moduledoc """
  Load-time enforceability check. The Store runs it on every snapshot a
  source loads, before publishing it, and `mix authzura.check` runs it on
  what it loads, so every `Authzura.Source` gets the same checks.

    * **Predicates and presets.** Each enforceable permission is checked
      with `Authzura.Compiler` in validation mode (`session: :validate`), which
      type-checks session references without binding values. Failure denies
      the permission and records its failing field. Read failures have
      severity `:deny` and write failures retain `:warning`.
    * **Root fields.** A permission whose `query_root_fields` name
      `select_by_pk` while the role cannot select every primary key column
      (or the table has none) is denied, path `["query_root_fields"]`,
      reason `{:select_by_pk_without_primary_key, missing_columns}`: Hasura
      refuses such metadata as inconsistent.
    * **Relationship keys.** A relationship whose mapping uses a column the
      adapter cannot batch as a preload key (`supported_key_kind?/1`) stays
      `preloadable?: false` (the struct default) and is recorded as a
      `:warning` naming the first such column. So is one with a pair whose two columns are not
      key-compatible (`{:incompatible_key_kinds, {local, pg_type}, {remote,
      pg_type}}`): both must share a `base_kind` (`smallint`, `integer` and
      `bigint` count as one; `text` and `varchar` are both `:text`), so
      `citext` pairs only with `citext` and `uuid` only with `uuid`, and enum
      columns must have the same enum type (name and schema). Otherwise the parent's values
      would be coerced, or fail to cast, against the target's key type.
      Every other relationship is granted `preloadable?: true`. Filters
      through a relationship that is not preloadable are still enforced
      faithfully, because `EXISTS` correlation needs no array parameters.

    * **Undecodable columns.** A table whose enforceable select
      permissions allow columns of base kind `:other` (an extension type such
      as PostGIS `geography` that the data repo's Postgrex types cannot
      decode, a composite, an array) gets one `:warning` with path
      `["columns"]` and reason `{:other_kind_columns, columns}`, the sorted
      names of those columns: the repo's Postgrex types must be able to
      decode them. They are left out of default column sets and read only
      when named. An extension type the repo does decode is not `:other`
      (introspection asks the repo's types module), so it gets no warning and is selected by
      default.

    * **Unquotable names.** Ecto raises, when it builds a query, on a schema,
      table or column name holding `"`. A table with such a name (its schema,
      its own name or a column's) has every `:ok` permission denied,
      path `[]`, reason `{:unquotable_identifier, name}`. A relationship to
      it is a `:warning` with the same reason and stays not preloadable, and
      a filter through such a relationship is denied as `{:unknown_table, ref}`.

  Everything else is returned unchanged. Diagnostics are appended in table,
  relationship and permission-key order, so the result is deterministic.
  """

  alias Authzura.Compiler
  alias Authzura.Model.{Column, Diagnostic, Permission, Relationship, Snapshot, Table}
  alias Authzura.Util

  # smallint, integer and bigint all bind as `bigint[]`.
  @integer_kinds Column.integer_kinds()

  @doc "Validates a snapshot as its source loaded it, denying what cannot be compiled."
  @spec validate(Snapshot.t(), module()) :: Snapshot.t()
  def validate(
        %Snapshot{tables: tables, permissions: permissions, diagnostics: existing} = snapshot,
        adapter
      ) do
    unquotable = unquotable_names(tables)
    {checked, warnings} = collect(tables, &check_table(&1, tables, unquotable, adapter))
    {permissions, denials} = snapshot_permissions(permissions, checked, unquotable, adapter)

    %{
      snapshot
      | tables: checked,
        permissions: permissions,
        diagnostics: existing ++ warnings ++ denials ++ other_kind_warnings(permissions, checked)
    }
  end

  @typep permissions :: %{
           {String.t(), Table.table_ref(), Permission.operation()} => Permission.t()
         }

  @doc "Validates permissions against an existing set of checked tables and relationships."
  @spec validate_permissions(permissions(), %{Table.table_ref() => Table.t()}, module()) ::
          {permissions(), [Diagnostic.t()]}
  def validate_permissions(permissions, tables, adapter) do
    validate_permissions(permissions, tables, unquotable_names(tables), adapter)
  end

  # With no introspected schema, preserve the source's original write diagnostics.
  # No write is indexed without its table.
  defp snapshot_permissions(permissions, tables, unquotable, adapter)
       when map_size(tables) == 0 do
    {reads, writes} =
      Map.split_with(permissions, fn {_, permission} -> permission.operation == :select end)

    {checked, diagnostics} = validate_permissions(reads, tables, unquotable, adapter)
    {Map.merge(checked, writes), diagnostics}
  end

  defp snapshot_permissions(permissions, tables, unquotable, adapter),
    do: validate_permissions(permissions, tables, unquotable, adapter)

  defp validate_permissions(permissions, tables, unquotable, adapter) do
    quotable = Map.drop(tables, Map.keys(unquotable))
    collect(permissions, &check_permission(&1, {quotable, unquotable}, adapter))
  end

  # Allowed columns of base kind `:other`, one warning per table.
  defp other_kind_warnings(permissions, tables) do
    allowed =
      for {_key, %Permission{operation: :select, status: :ok, table: ref, columns: columns}} <-
            permissions,
          reduce: %{} do
        acc -> Map.update(acc, ref, MapSet.new(columns), &MapSet.union(&1, MapSet.new(columns)))
      end

    for {ref, columns} <- Enum.sort(allowed),
        {:ok, table} <- [Table.fetch(tables, ref)],
        names =
          for({name, _pg_type} <- Table.other_kind_columns(table, Enum.sort(columns)), do: name),
        names != [] do
      %Diagnostic{
        severity: :warning,
        table: ref,
        path: ["columns"],
        reason: {:other_kind_columns, names}
      }
    end
  end

  # Maps every entry to `{entry, diagnostics}`, in key order.
  defp collect(map, check) do
    {entries, diagnostics} = map |> Enum.sort() |> Enum.map(check) |> Enum.unzip()
    {Map.new(entries), List.flatten(diagnostics)}
  end

  # Unquotable names: each table holding one, with the first such name.
  defp unquotable_names(tables) do
    for {ref, %Table{schema: schema, name: name, columns: columns}} <- tables,
        bad = Enum.find([schema, name | Enum.sort(Map.keys(columns))], &(not Util.quotable?(&1))),
        into: %{},
        do: {ref, bad}
  end

  # Relationship keys.

  defp check_table(
         {ref, %Table{relationships: relationships} = table},
         tables,
         unquotable,
         adapter
       ) do
    {relationships, warnings} =
      collect(relationships, &check_relationship(&1, ref, table, {tables, unquotable}, adapter))

    {{ref, %{table | relationships: relationships}}, warnings}
  end

  defp check_relationship(
         {name, %Relationship{} = rel},
         ref,
         table,
         {tables, unquotable},
         adapter
       ) do
    rel |> relationship_issue(table, tables, unquotable, adapter) |> key_warning(name, rel, ref)
  end

  defp relationship_issue(%Relationship{target: target} = rel, table, tables, unquotable, adapter) do
    case unquotable do
      %{^target => name} -> {:unquotable_identifier, name}
      %{} -> unsupported_key(rel, table, tables, adapter)
    end
  end

  defp key_warning(nil, name, rel, _ref), do: {{name, %{rel | preloadable?: true}}, []}

  defp key_warning(reason, name, rel, ref) do
    warning = %Diagnostic{severity: :warning, table: ref, path: [name], reason: reason}
    {{name, %{rel | preloadable?: false}}, [warning]}
  end

  defp unsupported_key(%Relationship{target: target, mapping: mapping}, table, tables, adapter) do
    remote = Map.get(tables, target)

    pairs =
      Enum.map(mapping, fn {local, name} ->
        {key_column(table, local), key_column(remote, name)}
      end)

    Enum.find_value(pairs, &unsupported_pair(&1, adapter)) ||
      Enum.find_value(pairs, &incompatible_pair/1)
  end

  defp unsupported_pair({local, remote}, adapter),
    do: unsupported_kind(local, adapter) || unsupported_kind(remote, adapter)

  # Both sides of a pair must bind as the same key type, or the parent's
  # values would be coerced (or fail to cast) against the target's.
  defp incompatible_pair({local, remote}),
    do: local |> key_compatible?(remote) |> incompatibility(local, remote)

  defp incompatibility(true, _local, _remote), do: nil

  defp incompatibility(false, %Column{name: local, pg_type: local_type}, %Column{
         name: remote,
         pg_type: remote_type
       }),
       do: {:incompatible_key_kinds, {local, local_type}, {remote, remote_type}}

  defp key_compatible?(%Column{base_kind: :enum, pg_type: type, type_schema: schema}, %Column{
         base_kind: :enum,
         pg_type: type,
         type_schema: schema
       }),
       do: true

  defp key_compatible?(%Column{base_kind: :enum}, %Column{}), do: false
  defp key_compatible?(%Column{base_kind: kind}, %Column{base_kind: kind}), do: true

  defp key_compatible?(%Column{base_kind: local}, %Column{base_kind: remote}),
    do: local in @integer_kinds and remote in @integer_kinds

  defp key_column(%Table{columns: %{} = columns}, name),
    do: Map.get(columns, name, {:missing, name})

  defp key_column(nil, name), do: {:missing, name}

  defp unsupported_kind({:missing, name}, _adapter), do: {:unknown_key_column, name}

  defp unsupported_kind(%Column{} = column, adapter),
    do: column |> adapter.supported_key_kind?() |> key_kind(column)

  defp key_kind(true, %Column{}), do: nil

  defp key_kind(false, %Column{name: name, pg_type: pg_type}),
    do: {:unsupported_key_kind, name, pg_type}

  defp check_permission(
         {key, %Permission{operation: operation, status: :ok, role: role, table: ref} = perm},
         {tables, unquotable},
         adapter
       ) do
    with :ok <- quotable(ref, unquotable),
         :ok <- by_pk_root(perm, tables),
         :ok <- validate_fields(perm, tables, adapter) do
      {{key, perm}, []}
    else
      {:error, path, reason} ->
        diagnostic = %Diagnostic{
          severity: if(operation == :select, do: :deny, else: :warning),
          role: role,
          table: ref,
          operation: operation,
          path: path,
          reason: reason
        }

        {{key, %{perm | status: {:denied, [diagnostic]}}}, [diagnostic]}
    end
  end

  defp check_permission({key, %Permission{} = perm}, _tables, _adapter), do: {{key, perm}, []}

  defp quotable(ref, unquotable) do
    case unquotable do
      %{^ref => name} -> {:error, [], {:unquotable_identifier, name}}
      %{} -> :ok
    end
  end

  # Hasura refuses, as inconsistent metadata, a `select_by_pk` root field
  # for a role that cannot select every primary key column (or on a table
  # without one).
  defp by_pk_root(
         %Permission{operation: :select, root_fields: fields, table: ref, columns: columns},
         tables
       )
       when is_list(fields) do
    with true <- :select_by_pk in fields,
         {:ok, %Table{primary_key: pk}} <- Table.fetch(tables, ref) do
      missing_key(pk, pk -- columns)
    else
      _no_by_pk_root -> :ok
    end
  end

  defp by_pk_root(%Permission{}, _tables), do: :ok

  # A primary key the role can select whole is enforceable; no key, or a
  # key column it cannot select, is not.
  defp missing_key([_ | _], []), do: :ok

  defp missing_key(_pk, missing),
    do: {:error, ["query_root_fields"], {:select_by_pk_without_primary_key, missing}}

  defp validate_fields(%Permission{table: ref} = permission, tables, adapter) do
    with {:ok, table} <- Table.fetch(tables, ref),
         ctx = Compiler.root_ctx(table, tables, :validate, adapter, :permission),
         :ok <- validate_predicates(permission, ctx) do
      validate_presets(permission.presets, ctx)
    else
      {:error, reason} -> {:error, ["filter"], reason}
      {:error, _path, _reason} = error -> error
    end
  end

  @predicates [:filter, :check, :fenced_filter, :fenced_check, :fence_guard]

  defp validate_predicates(%Permission{} = permission, ctx) do
    Enum.find_value(@predicates, :ok, fn field ->
      ast = Map.fetch!(permission, field)

      if required?(permission.operation, field) or not is_nil(ast),
        do: predicate_error(field, ast, ctx)
    end)
  end

  defp predicate_error(field, ast, ctx) do
    case Compiler.compile(ast, ctx) do
      {:ok, _dynamic} -> nil
      {:error, reason} -> {:error, [Atom.to_string(field)], reason}
    end
  end

  defp required?(:insert, :check), do: true
  defp required?(op, :filter) when op in [:select, :update, :delete], do: true
  defp required?(_op, _field), do: false

  defp validate_presets(presets, %{table: %Table{columns: columns} = table} = ctx) do
    presets
    |> Enum.sort()
    |> Enum.find_value(:ok, fn {name, operand} ->
      with {:ok, column} <- Map.fetch(columns, name),
           :ok <- Compiler.validate_preset(operand, column, ctx) do
        nil
      else
        :error -> {:error, ["presets", name], {:unknown_column, Table.ref(table), name}}
        {:error, reason} -> {:error, ["presets", name], reason}
      end
    end)
  end
end
