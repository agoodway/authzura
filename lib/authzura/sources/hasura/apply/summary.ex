defmodule Authzura.Sources.Hasura.Apply.Summary do
  @moduledoc false
  # What a candidate document changes against the stored one: the changed
  # sections and tables, the grants it removes, and the ways it widens
  # access. Every entry names roles, tables, operations and kinds of change,
  # never metadata values.

  alias Authzura.Sources.Hasura.Metadata

  @type widening ::
          {String.t(), String.t(), atom(), :new_grant | :filter_removed | :filter_changed}
          | {String.t(), String.t(), :select, :columns_added | :aggregations_allowed}
          | :inherited_roles

  @type t :: %{
          changed: %{sections: [String.t()], tables: [String.t()]},
          removed: [{String.t(), String.t(), atom()}],
          widened: [widening()]
        }

  # The permission keys holding a row filter or check.
  @filter_keys ["filter", "check"]

  @doc "Summarizes `document` against `stored` (`nil` when nothing is stored)."
  @spec build(map(), map() | nil) :: t()
  def build(document, stored) do
    stored = stored || %{}

    %{
      changed: changed(document, stored),
      removed: removed_grants(document, stored),
      widened: widened(document, stored)
    }
  end

  @doc "The summary's output lines, in a stable order."
  @spec lines(t()) :: [String.t()]
  def lines(%{changed: %{sections: sections, tables: tables}, removed: removed, widened: widened}) do
    Enum.map(sections, &"changed section #{&1}") ++
      Enum.map(tables, &"changed table #{&1}") ++
      Enum.map(widened, &widened_line/1) ++
      Enum.map(removed, fn {role, table, operation} -> "removed #{role} #{table} #{operation}" end)
  end

  defp widened_line(:inherited_roles), do: "widened inherited_roles"
  defp widened_line({role, table, op, :new_grant}), do: "widened #{role} #{table} #{op} new grant"

  defp widened_line({role, table, op, :filter_removed}),
    do: "widened #{role} #{table} #{op} filter removed"

  defp widened_line({role, table, op, :filter_changed}),
    do: "widened #{role} #{table} #{op} filter changed"

  defp widened_line({role, table, :select, :columns_added}),
    do: "widened #{role} #{table} select columns added"

  defp widened_line({role, table, :select, :aggregations_allowed}),
    do: "widened #{role} #{table} select aggregations allowed"

  @doc "The top-level sections and `schema.table` entries that differ."
  @spec changed(map(), map()) :: %{sections: [String.t()], tables: [String.t()]}
  def changed(document, stored) do
    old_tables = table_index(stored)
    new_tables = table_index(document)

    sections = differing_keys(stored, document)

    tables =
      old_tables
      |> differing_keys(new_tables)
      |> Enum.map(&label/1)
      |> Enum.uniq()
      |> Enum.sort()

    %{sections: sections, tables: tables}
  end

  defp differing_keys(old, new) do
    (Map.keys(old) ++ Map.keys(new))
    |> Enum.uniq()
    |> Enum.reject(&(Map.get(old, &1) == Map.get(new, &1)))
    |> Enum.sort()
  end

  @doc "`{role, \"schema.table\", operation}` for every stored grant `document` drops."
  @spec removed_grants(map(), map()) :: [{String.t(), String.t(), atom()}]
  def removed_grants(document, stored) do
    new_tables = table_index(document)

    for {key, table} <- table_index(stored),
        {role, operation} <- Map.keys(grants(table)) -- Map.keys(grants(new_tables[key])) do
      {role, label(key), operation}
    end
    |> Enum.uniq()
    |> Enum.sort()
  end

  @doc """
  The ways `document` grants more than `stored`, per source, table, role and
  operation, and whether `inherited_roles` changed.
  """
  @spec widened(map(), map()) :: [widening()]
  def widened(document, stored) do
    old_tables = table_index(stored)

    grants =
      for {key, table} <- table_index(document),
          old = grants(old_tables[key]),
          {{role, operation}, permission} <- grants(table),
          kind <- widenings(operation, permission, Map.fetch(old, {role, operation})) do
        {role, label(key), operation, kind}
      end

    inherited =
      if Map.get(document, "inherited_roles") == Map.get(stored, "inherited_roles"),
        do: [],
        else: [:inherited_roles]

    Enum.sort(Enum.uniq(grants)) ++ inherited
  end

  defp widenings(_operation, _permission, :error), do: [:new_grant]

  defp widenings(operation, permission, {:ok, old}) do
    filters = Enum.flat_map(@filter_keys, &filter_change(old[&1], permission[&1]))
    filters ++ select_widenings(operation, old, permission)
  end

  defp filter_change(same, same), do: []

  defp filter_change(old, new) do
    if empty_filter?(new) and not empty_filter?(old),
      do: [:filter_removed],
      else: [:filter_changed]
  end

  defp empty_filter?(filter), do: filter in [nil, %{}]

  defp select_widenings(:select, old, new) do
    columns = if columns_added?(old["columns"], new["columns"]), do: [:columns_added], else: []

    aggregations =
      if new["allow_aggregations"] == true and old["allow_aggregations"] != true,
        do: [:aggregations_allowed],
        else: []

    columns ++ aggregations
  end

  defp select_widenings(_operation, _old, _new), do: []

  defp columns_added?("*", _new), do: false
  defp columns_added?(_old, "*"), do: true
  defp columns_added?(old, new), do: List.wrap(new) -- List.wrap(old) != []

  # `{role, operation} => permission` for a table entry (`nil` for none).
  defp grants(nil), do: %{}

  defp grants(table) do
    for {field, operation} <- Metadata.operations(),
        %{"role" => role} = entry <- Map.get(table, field, []),
        into: %{},
        do: {{role, operation}, Map.get(entry, "permission", %{})}
  end

  @doc "`{source, schema, name} => table entry` for every table in every source."
  @spec table_index(map()) :: %{{String.t(), String.t(), String.t()} => map()}
  def table_index(document) do
    for %{"name" => source} = entry <- Map.get(document, "sources", []),
        %{"table" => %{"schema" => schema, "name" => name}} = table <-
          Map.get(entry, "tables", []),
        into: %{},
        do: {{source, schema, name}, table}
  end

  defp label({_source, schema, name}), do: Metadata.label({schema, name})
end
