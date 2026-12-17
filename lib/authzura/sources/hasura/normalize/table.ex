defmodule Authzura.Sources.Hasura.Normalize.Table do
  @moduledoc false
  # A tracked table as the engine parses (`FromJSON (TableMetadata b)`,
  # `Hasura/Table/Metadata.hs:227-293`) and stores it (`tableMetaToOrdJSON`,
  # `Hasura/RQL/Types/Metadata/Serialization.hs:146-258`).

  import Authzura.Sources.Hasura.Normalize.Parse

  alias Authzura.Sources.Hasura.Normalize.{Parse, Permission, Relationship}

  # `expectedKeySet`, `Hasura/Table/Metadata.hs:276-293`: any other key fails.
  @keys ~w(table is_enum configuration object_relationships array_relationships
           insert_permissions select_permissions update_permissions delete_permissions
           event_triggers computed_fields remote_relationships apollo_federation_config
           logical_model)

  # `TableCustomRootFields`, `Hasura/Table/Cache.hs:239-334`.
  @root_fields ~w(select select_by_pk select_aggregate select_stream insert insert_one
                  update update_by_pk update_many delete delete_by_pk)

  # The keys of the table's own parts that `configuration!/2` and
  # `computed_fields!/2` read (`Cache.hs:900-922`, `Metadata.hs:105-114`).
  @configuration_keys ~w(custom_root_fields custom_column_names column_config custom_name comment)
  @column_config_keys ~w(custom_name comment)
  @root_field_keys ~w(name comment)
  @computed_field_keys ~w(name definition comment)
  @computed_definition_keys ~w(function table_argument session_argument)

  @doc """
  Raises for a key no parser of a table entry reads, anywhere in it: the
  table, its configuration, computed fields, relationships and permissions.
  The entry may lack its `table` (a step's value), and `path` ends with its
  label. The error names the place, never the key.
  """
  @spec known_keys!(map(), Parse.path()) :: :ok
  def known_keys!(table, path) when is_map(table) do
    known_keys!(table, @keys, path, "table metadata")
    known_configuration!(Map.get(table, "configuration"), path ++ ["configuration"])
    string_keys!(Map.take(table, ["configuration", "computed_fields"]), path)

    for %{"name" => name} = field <- maps(Map.get(table, "computed_fields")) do
      at = path ++ ["computed_fields", name]
      known_keys!(field, @computed_field_keys, at, "a computed field")
      known_keys!(Map.get(field, "definition"), @computed_definition_keys, at, "a computed field")
    end

    Relationship.known_keys!(table, path)
    Permission.known_keys!(table, path)
  end

  defp known_configuration!(configuration, path) when is_map(configuration) do
    known_keys!(configuration, @configuration_keys, path, "table configuration")

    known_keys!(
      Map.get(configuration, "custom_root_fields"),
      @root_fields,
      path ++ ["custom_root_fields"],
      "table configuration"
    )

    for {key, root_field} <- as_map(Map.get(configuration, "custom_root_fields")) do
      known_keys!(
        root_field,
        @root_field_keys,
        path ++ ["custom_root_fields", to_string(key)],
        "table configuration"
      )
    end

    for {column, config} <- as_map(Map.get(configuration, "column_config")) do
      known_keys!(
        config,
        @column_config_keys,
        path ++ ["column_config", to_string(column)],
        "table configuration"
      )
    end

    :ok
  end

  defp known_configuration!(_configuration, _path), do: :ok

  defp as_map(%{__struct__: _}), do: %{}
  defp as_map(%{} = value), do: value
  defp as_map(_value), do: %{}

  @doc "Parses and serializes one table entry; `path` ends with the entry's label."
  @spec parse!(term(), Parse.path()) :: map()
  def parse!(value, path) do
    object = object!(value, path)
    known_keys!(object, @keys, path, "table metadata")

    %{"table" => required!(object, "table", path, &qualified!/2)}
    |> put_true("is_enum", optional(object, "is_enum", path, &boolean!/2, false))
    |> put_present("configuration", optional(object, "configuration", path, &configuration!/2))
    |> put_non_empty(
      "object_relationships",
      Relationship.relationships!(object, "object_relationships", :object, path)
    )
    |> put_non_empty(
      "array_relationships",
      Relationship.relationships!(object, "array_relationships", :array, path)
    )
    |> put_non_empty("computed_fields", computed_fields!(object, path))
    |> put_permissions(object, path)
  end

  defp put_permissions(table, object, path) do
    Enum.reduce(Permission.sections(), table, fn {key, kind}, acc ->
      put_non_empty(acc, key, Permission.section!(Map.get(object, key), kind, path ++ [key]))
    end)
  end

  # Table configuration.

  # `FromJSON (TableConfig b)`, `Hasura/Table/Cache.hs:900-922`, stored only
  # when it differs from `emptyTableConfig` (`Cache.hs:851-853`,
  # `Serialization.hs:184-187`). Returns `nil` for the empty config.
  defp configuration!(value, path) do
    object = object!(value, path)
    root_fields = optional(object, "custom_root_fields", path, &custom_root_fields!/2, %{})
    columns = column_config!(object, path)
    custom_name = optional(object, "custom_name", path, &gql_name!/2)
    comment = optional(object, "comment", path, &comment!/2)

    if root_fields == %{} and columns == %{} and custom_name == nil and comment == nil,
      do: nil,
      else: serialize_configuration(root_fields, columns, custom_name, comment)
  end

  # `ToJSON (TableConfig b)`, `Cache.hs:924-937`: `custom_root_fields`,
  # `custom_column_names` and `column_config` are always written once the
  # config is stored; nulls are filtered out.
  defp serialize_configuration(root_fields, columns, custom_name, comment) do
    %{
      "custom_root_fields" =>
        Map.new(root_fields, fn {key, field} -> {key, root_field_json(field)} end),
      "custom_column_names" =>
        for({column, {name, _}} <- columns, name != nil, into: %{}, do: {column, name}),
      "column_config" =>
        for(
          {column, config} <- columns,
          config != {nil, nil},
          into: %{},
          do: {column, column_json(config)}
        )
    }
    |> put_present("custom_name", custom_name)
    |> put_present("comment", comment)
  end

  # `FromJSON TableCustomRootFields`, `Cache.hs:303-334`. Root fields left at
  # their default are not kept; two fields with one name fail.
  defp custom_root_fields!(value, path) do
    object = object!(value, path)

    fields =
      for key <- @root_fields,
          field = root_field!(Map.get(object, key), path ++ [key]),
          field != nil,
          into: %{},
          do: {key, field}

    names = for {_key, {name, _comment}} <- fields, name != nil, do: name

    if Enum.uniq(names) == names,
      do: fields,
      else: invalid!(path, "duplicated custom root field names")
  end

  # `FromJSON CustomRootField`, `Cache.hs:217-225`: `null` is the default, a
  # string is a name (`G.mkName`; not a valid name reads as no name), an
  # object has `name` and `comment`. `{name, comment}` or `nil` for the default.
  defp root_field!(nil, _path), do: nil

  defp root_field!(name, _path) when is_binary(name),
    do: if(gql_name?(name), do: {name, nil}, else: nil)

  defp root_field!(%{} = object, path) do
    case {optional(object, "name", path, &gql_name!/2),
          optional(object, "comment", path, &comment!/2)} do
      {nil, nil} -> nil
      field -> field
    end
  end

  defp root_field!(_value, path), do: invalid!(path, "expected an object, a string or null")

  # `ToJSON CustomRootField`, `Cache.hs:227-234`.
  defp root_field_json({name, nil}), do: name
  defp root_field_json({name, comment}), do: %{"name" => name, "comment" => comment}

  # `parseColumnConfig`, `Cache.hs:918-922`: `column_config` merged with the
  # legacy `custom_column_names`, `column_config` taking precedence
  # (`Semigroup ColumnConfig`, `Cache.hs:824-830`). Values are
  # `{custom_name, comment}`.
  defp column_config!(object, path) do
    configs = optional(object, "column_config", path, &column_configs!/2, %{})
    legacy = optional(object, "custom_column_names", path, &legacy_names!/2, %{})

    Map.merge(legacy, configs, fn _column, {legacy_name, nil}, {name, comment} ->
      {name || legacy_name, comment}
    end)
  end

  defp column_configs!(value, path) do
    for {column, config} <- object!(value, path), into: %{} do
      at = path ++ [column]
      config = object!(config, at)

      {column,
       {optional(config, "custom_name", at, &gql_name!/2),
        optional(config, "comment", at, &comment!/2)}}
    end
  end

  defp legacy_names!(value, path) do
    for {column, name} <- object!(value, path),
        into: %{},
        do: {column, {gql_name!(name, path ++ [column]), nil}}
  end

  # `ToJSON ColumnConfig`, `Cache.hs:806-813`.
  defp column_json({name, comment}),
    do: %{} |> put_present("custom_name", name) |> put_present("comment", comment)

  # Computed fields.

  # `FromJSON (ComputedFieldMetadata b)`, `Hasura/Table/Metadata.hs:105-114`,
  # with the Postgres `ComputedFieldDefinition`
  # (`Hasura/Backends/Postgres/Types/ComputedField.hs:26-52`); stored by
  # `computedFieldMetaToOrdJSON` (`Serialization.hs:252-258`).
  defp computed_fields!(object, path) do
    optional(
      object,
      "computed_fields",
      path,
      &named_list!(
        &1,
        &2,
        fn field, at -> computed_field!(field, at) end,
        "name",
        "computed field"
      ),
      []
    )
  end

  defp computed_field!(value, path) do
    object = object!(value, path)
    name = required!(object, "name", path, &non_empty!/2)
    path = List.replace_at(path, -1, name)

    %{
      "name" => name,
      "definition" => required!(object, "definition", path, &computed_definition!/2)
    }
    |> put_present("comment", optional(object, "comment", path, &comment!/2))
  end

  defp computed_definition!(value, path) do
    object = object!(value, path)

    %{"function" => required!(object, "function", path, &qualified!/2)}
    |> put_present("table_argument", optional(object, "table_argument", path, &string!/2))
    |> put_present("session_argument", optional(object, "session_argument", path, &string!/2))
  end
end
