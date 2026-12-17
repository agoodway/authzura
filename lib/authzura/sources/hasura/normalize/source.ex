defmodule Authzura.Sources.Hasura.Normalize.Source do
  @moduledoc false
  # A Postgres source as the engine parses (`FromJSONWithContext ...
  # (SourceMetadata b)`, `Hasura/RQL/Types/Metadata/Common.hs:156-168`) and
  # stores it (`sourceMetaToOrdJSON`, `Serialization.hs:111-144`), with its
  # tracked functions (`Hasura/Function/Metadata.hs`, `Hasura/Function/Cache.hs`).

  import Authzura.Sources.Hasura.Normalize.Parse

  alias Authzura.Sources.Hasura.Metadata
  alias Authzura.Sources.Hasura.Normalize.{Connection, Parse, Sections, Table}

  # The keys the parsers below read, and those of the sections `Sections`
  # refuses unless empty (`Metadata.hs`, `Hasura/RQL/Types/Metadata/Common.hs`).
  @section_keys ~w(native_queries stored_procedures logical_models query_tags health_check)
  @keys ~w(name kind tables functions configuration customization) ++ @section_keys
  @function_keys ~w(function configuration permissions comment)
  @function_configuration_keys ~w(session_argument exposed_as custom_name custom_root_fields response)
  @function_root_field_keys ~w(function function_aggregate)
  @function_permission_keys ~w(role)
  @customization_keys ~w(root_fields type_names naming_convention)
  @root_fields_keys ~w(namespace prefix suffix)
  @type_names_keys ~w(prefix suffix)

  @doc """
  The names of the source settings the reader leaves out of its result when
  they are empty: customization and its parts, and the sections `Sections`
  refuses unless empty.
  """
  @spec optional_keys() :: [String.t()]
  def optional_keys,
    do:
      Enum.uniq(
        ["customization" | @customization_keys] ++
          @root_fields_keys ++ @type_names_keys ++ @section_keys
      )

  @doc """
  Raises for a key no parser of a source entry reads, anywhere in it: the
  source, its connection, customization, functions and tables. The entry's
  `path` ends with its label. The error names the place, never the key.
  """
  @spec known_keys!(map(), Parse.path()) :: :ok
  def known_keys!(source, path) when is_map(source) do
    known_keys!(source, @keys, path, "a source")
    string_keys!(Map.drop(source, ["tables", "functions"]), path)
    Connection.known_keys!(Map.get(source, "configuration"), path ++ ["configuration"])
    known_customization!(Map.get(source, "customization"), path ++ ["customization"])

    for {entry, i} <- source |> Map.get("functions") |> maps() |> Enum.with_index() do
      known_function!(entry, path ++ ["functions", Sections.object_label(entry, "function", i)])
    end

    for {entry, i} <- source |> Map.get("tables") |> maps() |> Enum.with_index() do
      Table.known_keys!(entry, path ++ ["tables", Sections.table_label(entry, i)])
    end

    :ok
  end

  @doc """
  `known_keys!/2` for a function entry, which may lack its `function` (a
  step's value).
  """
  @spec known_function!(map(), Parse.path()) :: :ok
  def known_function!(entry, path) when is_map(entry) do
    known_keys!(entry, @function_keys, path, "function metadata")
    string_keys!(entry, path)
    configuration = Map.get(entry, "configuration")
    known_keys!(configuration, @function_configuration_keys, path, "function metadata")

    if is_map(configuration),
      do:
        known_keys!(
          Map.get(configuration, "custom_root_fields"),
          @function_root_field_keys,
          path,
          "function metadata"
        )

    for {permission, i} <- entry |> Map.get("permissions") |> list_or_none() |> Enum.with_index(),
        do:
          known_keys!(
            permission,
            @function_permission_keys,
            path ++ ["permissions", to_string(i)],
            "a function permission"
          )

    :ok
  end

  defp list_or_none(values) when is_list(values), do: values
  defp list_or_none(_values), do: []

  defp known_customization!(customization, path) when is_map(customization) do
    known_keys!(customization, @customization_keys, path, "source customization")

    known_keys!(
      Map.get(customization, "root_fields"),
      @root_fields_keys,
      path,
      "source customization"
    )

    known_keys!(
      Map.get(customization, "type_names"),
      @type_names_keys,
      path,
      "source customization"
    )
  end

  defp known_customization!(_customization, _path), do: :ok

  @doc "Parses and serializes the source at `index` of `sources`."
  @spec parse!(term(), non_neg_integer()) :: map()
  def parse!(value, index) do
    object = object!(value, ["sources", Sections.source_label(value, index)])
    name = required!(object, "name", ["sources", to_string(index)], &non_empty!/2)
    path = ["sources", name]

    # Non-Postgres kinds are refused by `Sections.check!/2`; the stored kind
    # is always the long name.
    optional(object, "kind", path, &enum!(&1, &2, Metadata.postgres_kinds()))

    %{
      "name" => name,
      "kind" => "postgres",
      "tables" => required!(object, "tables", path, &tables!/2),
      "configuration" => required!(object, "configuration", path, &Connection.configuration!/2)
    }
    |> put_non_empty("functions", optional(object, "functions", path, &functions!/2, []))
    |> put_non_empty(
      "customization",
      optional(object, "customization", path, &customization!/2, %{})
    )
  end

  # `oMapFromL _tmTable` (`Common.hs:159`): a later entry for the same table
  # replaces an earlier one; stored sorted by table (`Serialization.hs:123`).
  defp tables!(tables, path) when is_list(tables) do
    tables
    |> Enum.with_index()
    |> Enum.map(fn {table, i} ->
      Table.parse!(table, path ++ [Sections.table_label(table, i)])
    end)
    |> last_wins_sorted(&identity_key(&1["table"]))
  end

  defp tables!(_tables, path), do: invalid!(path, "expected a list")

  # `oMapFromL _fmFunction` (`Common.hs:160`), sorted by function
  # (`Serialization.hs:124`).
  defp functions!(functions, path) when is_list(functions) do
    functions
    |> Enum.with_index()
    |> Enum.map(fn {function, i} ->
      function!(function, path ++ [Sections.object_label(function, "function", i)])
    end)
    |> last_wins_sorted(&identity_key(&1["function"]))
  end

  defp functions!(_functions, path), do: invalid!(path, "expected a list")

  # `FromJSON (FunctionMetadata b)` (`Hasura/Function/Metadata.hs:41-53`);
  # `functionMetadataToOrdJSON` (`Serialization.hs:367-381`) drops the empty
  # configuration, no permissions and an absent comment.
  defp function!(value, path) do
    object = object!(value, path)

    %{"function" => required!(object, "function", path, &qualified!/2)}
    |> put_present(
      "configuration",
      optional(object, "configuration", path, &function_configuration!/2)
    )
    |> put_non_empty(
      "permissions",
      optional(object, "permissions", path, &function_permissions!/2, [])
    )
    |> put_present("comment", optional(object, "comment", path, &string!/2))
  end

  # `FromJSON (FunctionConfig b)` (`Hasura/Function/Cache.hs:314-327`),
  # stored with `omitNothingFields` (`Cache.hs:329-331`), so
  # `custom_root_fields` is always written. `nil` when equal to
  # `emptyFunctionConfig` (`Cache.hs:334-335`). Postgres has no function
  # `response` (`FunctionReturnType b = XDisable`, `Hasura/RQL/Types/Backend.hs:249-250`).
  defp function_configuration!(value, path) do
    object = object!(value, path)

    if Map.get(object, "response") != nil,
      do: invalid!(path ++ ["response"], "not supported for Postgres")

    config =
      %{}
      |> put_present("session_argument", optional(object, "session_argument", path, &string!/2))
      |> put_present(
        "exposed_as",
        optional(object, "exposed_as", path, &enum!(&1, &2, ["query", "mutation"]))
      )
      |> put_present("custom_name", optional(object, "custom_name", path, &gql_name!/2))

    root_fields = optional(object, "custom_root_fields", path, &function_root_fields!/2, %{})

    if config == %{} and root_fields == %{},
      do: nil,
      else: Map.put(config, "custom_root_fields", root_fields)
  end

  # `FromJSON FunctionCustomRootFields`, `Cache.hs:167-185`.
  defp function_root_fields!(value, path) do
    object = object!(value, path)

    fields =
      %{}
      |> put_present("function", optional(object, "function", path, &gql_name!/2))
      |> put_present(
        "function_aggregate",
        optional(object, "function_aggregate", path, &gql_name!/2)
      )

    case fields do
      %{"function" => same, "function_aggregate" => same} ->
        invalid!(path, "duplicated custom root field names")

      fields ->
        fields
    end
  end

  # `[FunctionPermissionInfo]` (`Cache.hs:110-125`), a list kept in order.
  defp function_permissions!(permissions, path) do
    list!(permissions, path, fn permission, at ->
      %{"role" => required!(object!(permission, at), "role", at, &non_empty!/2)}
    end)
  end

  # `SourceCustomization` (`Hasura/RQL/Types/SourceCustomization.hs:225-250`,
  # generic parser, `omitNothingFields`); dropped when equal to
  # `emptySourceCustomization` (`Serialization.hs:131-133`).
  defp customization!(value, path) do
    object = object!(value, path)

    %{}
    |> put_present(
      "root_fields",
      optional(object, "root_fields", path, &names!(&1, &2, @root_fields_keys))
    )
    |> put_present(
      "type_names",
      optional(object, "type_names", path, &names!(&1, &2, @type_names_keys))
    )
    |> put_present(
      "naming_convention",
      optional(
        object,
        "naming_convention",
        path,
        &enum!(&1, &2, ["hasura-default", "graphql-default"])
      )
    )
  end

  # `RootFieldsCustomization` and `SourceTypeCustomization`
  # (`SourceCustomization.hs:98-146`): optional GraphQL names.
  defp names!(value, path, keys) do
    object = object!(value, path)

    Enum.reduce(keys, %{}, fn key, acc ->
      put_present(acc, key, optional(object, key, path, &gql_name!/2))
    end)
  end
end
