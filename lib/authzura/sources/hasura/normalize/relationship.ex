defmodule Authzura.Sources.Hasura.Normalize.Relationship do
  @moduledoc false
  # Table relationships as the engine parses
  # (`Hasura/RQL/Types/Relationships/Local.hs`) and stores them
  # (`relDefToOrdJSON`, `Hasura/RQL/Types/Metadata/Serialization.hs:244-250`).

  import Authzura.Sources.Hasura.Normalize.Parse

  alias Authzura.Sources.Hasura.Normalize.Parse

  # The keys the parsers below read; the engine ignores any other
  # (`Local.hs:47-68`, `128-152`, `180-191`, `289-357`).
  @keys ~w(name using comment)
  @using_keys ~w(foreign_key_constraint_on manual_configuration)
  @foreign_key_keys ~w(table column columns)
  @manual_keys ~w(remote_table remote_native_query column_mapping insertion_order)

  @doc """
  Raises for a key no parser here reads, in any relationship of `table`, an
  entry `Table.parse!/2` accepts whose label ends `path`. The error names the
  place, never the key.
  """
  @spec known_keys!(map(), Parse.path()) :: :ok
  def known_keys!(table, path) do
    for key <- ["object_relationships", "array_relationships"],
        %{"name" => name} = rel <- maps(Map.get(table, key)) do
      at = path ++ [key, name]
      known_keys!(rel, @keys, at, "a relationship")
      known_using!(Map.get(rel, "using"), at ++ ["using"])
      string_keys!(rel, at)
    end

    :ok
  end

  defp known_using!(using, path) when is_map(using) do
    known_keys!(using, @using_keys, path, "a relationship")
    known_keys!(using["foreign_key_constraint_on"], @foreign_key_keys, path, "a relationship")
    known_keys!(using["manual_configuration"], @manual_keys, path, "a relationship")
  end

  defp known_using!(_using, _path), do: :ok

  @doc """
  The `:object` or `:array` relationships of a table entry under `key`:
  `RelDef` (`Local.hs:47-68`), names unique per list and sorted by name.
  """
  @spec relationships!(map(), String.t(), :object | :array, Parse.path()) :: [map()]
  def relationships!(object, key, kind, path) do
    optional(
      object,
      key,
      path,
      &named_list!(
        &1,
        &2,
        fn rel, at -> relationship!(rel, kind, at) end,
        "name",
        "relationship"
      ),
      []
    )
  end

  defp relationship!(value, kind, path) do
    object = object!(value, path)
    name = required!(object, "name", path, &non_empty!/2)
    path = List.replace_at(path, -1, name)

    %{"name" => name, "using" => required!(object, "using", path, &using!(&1, kind, &2))}
    |> put_present("comment", optional(object, "comment", path, &string!/2))
  end

  # `FromJSON (RelUsing b a)`, `Local.hs:180-191`: exactly one of the two
  # keys, a present `null` counting as present.
  defp using!(value, kind, path) do
    object = object!(value, path)

    case {Map.fetch(object, "foreign_key_constraint_on"),
          Map.fetch(object, "manual_configuration")} do
      {{:ok, fk}, :error} ->
        %{
          "foreign_key_constraint_on" =>
            foreign_key!(fk, kind, path ++ ["foreign_key_constraint_on"])
        }

      {:error, {:ok, manual}} ->
        %{"manual_configuration" => manual!(manual, path ++ ["manual_configuration"])}

      _ ->
        invalid!(path, "expected one of foreign_key_constraint_on or manual_configuration")
    end
  end

  # `ObjRelUsingChoice` (`Local.hs:289-321`) and `ArrRelUsingFKeyOn`
  # (`Local.hs:338-357`). A single column is stored as `column` (or a bare
  # string), several as `columns`.
  defp foreign_key!(%{} = object, _kind, path) do
    table = required!(object, "table", path, &qualified!/2)

    case {Map.get(object, "column"), Map.get(object, "columns")} do
      {column, nil} when column != nil ->
        remote_columns(table, fk_columns!(column, path ++ ["column"]))

      {nil, columns} when columns != nil ->
        remote_columns(table, fk_columns!(columns, path ++ ["columns"]))

      _ ->
        invalid!(path, "expected exactly one of column or columns")
    end
  end

  defp foreign_key!(value, :object, path) do
    case fk_columns!(value, path) do
      [column] -> column
      columns -> columns
    end
  end

  defp foreign_key!(_value, :array, path), do: invalid!(path, "expected an object with table")

  defp remote_columns(table, [column]), do: %{"table" => table, "column" => column}
  defp remote_columns(table, columns), do: %{"table" => table, "columns" => columns}

  defp fk_columns!(column, _path) when is_binary(column), do: [column]
  defp fk_columns!([_ | _] = columns, path), do: list!(columns, path, &string!/2)
  defp fk_columns!(_columns, path), do: invalid!(path, "expected a column or a non-empty list")

  # `RelManualTableConfig` (`Local.hs:128-152`); `insertion_order` is always
  # written, `null` when absent (`optionalFieldOrIncludedNull'`). A manual
  # relationship to a native query is a native-query feature.
  defp manual!(value, path) do
    object = object!(value, path)

    case object do
      %{"remote_table" => table} when table != nil ->
        %{
          "remote_table" => qualified!(table, path ++ ["remote_table"]),
          "column_mapping" => required!(object, "column_mapping", path, &column_mapping!/2),
          "insertion_order" =>
            optional(
              object,
              "insertion_order",
              path,
              &enum!(&1, &2, ["before_parent", "after_parent"])
            )
        }

      %{"remote_native_query" => query} when query != nil ->
        fail!(:unsupported_section, path ++ ["remote_native_query"])

      _ ->
        invalid!(path ++ ["remote_table"], "required key is missing")
    end
  end

  defp column_mapping!(value, path) do
    for {from, to} <- object!(value, path), into: %{}, do: {from, string!(to, path ++ [from])}
  end
end
