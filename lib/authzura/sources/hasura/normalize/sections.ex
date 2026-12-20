defmodule Authzura.Sources.Hasura.Normalize.Sections do
  @moduledoc false
  # Refuses sections Authzura does not write unless they are absent or equal
  # to the engine's empty value. Runs on the candidate and on the stored
  # baseline; it only scans, so a malformed document is left to the parser.

  alias Authzura.Sources.Hasura.Metadata
  alias Authzura.Sources.Hasura.Normalize.Parse

  # Top-level sections and the keys of their empty value. A key whose value
  # is `nil` or its listed default counts as empty.
  @top_level [
    # `parseNonSourcesMetadata` defaults, `Hasura/RQL/Types/Metadata/Common.hs:301-328`.
    {"remote_schemas", %{}},
    {"query_collections", %{}},
    {"allowlist", %{}},
    {"cron_triggers", %{}},
    # `o .:? "rest_endpoints" .!= []`, `Hasura/RQL/Types/Metadata.hs:178`.
    {"rest_endpoints", %{}},
    # `emptyNetwork = Network []`, `server/lib/hasura-extras/src/Network/Types/Extended.hs:37`.
    {"network", %{"tls_allowlist" => []}},
    # `emptyOpenTelemetryConfig`, `Hasura/RQL/Types/OpenTelemetry.hs:108-115`.
    {"opentelemetry", %{}},
    # `emptyApiLimit`, `Hasura/RQL/Types/ApiLimit.hs:92-93`.
    {"api_limits", %{"disabled" => false}},
    # `emptyMetricsConfig = MetricsConfig False False`, `Hasura/RQL/Types/Common.hs:650-651`.
    {"metrics_config", %{"analyze_query_variables" => false, "analyze_response_body" => false}},
    # `backendConfigsToOrdJSON = ifNotEmpty (== mempty)`, `Serialization.hs:426-427`.
    {"backend_configs", %{}},
    # `SetGraphqlIntrospectionOptions` is a set of roles; empty is `mempty`.
    {"graphql_schema_introspection", %{"disabled_for_roles" => []}}
  ]

  # The sections `Normalize` copies unchanged, with their empty values
  # (`emptyCustomTypes`, `Hasura/RQL/Types/CustomTypes.hs:108`).
  @copied [
    {"actions", %{}},
    {"custom_types", %{"enums" => [], "input_objects" => [], "objects" => [], "scalars" => []}}
  ]
  @empty_values Map.new(@top_level ++ @copied)

  # Source lists kept only when non-empty, `Serialization.hs:125-127`.
  @source_lists ["native_queries", "stored_procedures", "logical_models"]
  # `Maybe` source fields stored whenever present, `Serialization.hs:129,134`.
  @source_optional ["query_tags", "health_check"]
  # Table lists kept only when non-empty, `Serialization.hs:206-241`.
  @table_lists ["remote_relationships", "event_triggers"]
  # `Maybe` table fields stored whenever present, `Serialization.hs:183,242`.
  @table_optional ["apollo_federation_config", "logical_model"]

  # Backend kind names for vanilla Postgres (`backendTextNames`,
  # `Hasura/RQL/Types/BackendType.hs:188-208`); an absent kind defaults to
  # Postgres (`Hasura/RQL/Types/Metadata.hs:213`).
  @postgres_kinds [nil | Metadata.postgres_kinds()]

  @doc "Raises `:unsupported_section` for the first non-empty unsupported section."
  @spec check!(term(), :candidate | :stored) :: :ok
  def check!(doc, side) when is_map(doc) do
    for {key, defaults} <- @top_level, not empty?(Map.get(doc, key), defaults) do
      refuse!([key], side)
    end

    for {source, label} <- labelled(Map.get(doc, "sources"), &source_label/2),
        do: check_source!(source, label, side)

    :ok
  end

  def check!(_doc, _side), do: :ok

  defp check_source!(source, label, side) when is_map(source) do
    path = ["sources", label]

    if Map.get(source, "kind") not in @postgres_kinds, do: refuse!(path ++ ["kind"], side)
    with [unsupported | _rest] <- unsupported(source), do: refuse!(path ++ unsupported, side)
  end

  defp check_source!(_source, _label, _side), do: :ok

  # The paths in a source of the sections Authzura does not write.
  defp unsupported(source) do
    sections(source, @source_lists, @source_optional) ++
      for {table, label} <- labelled(source["tables"], &table_label/2),
          [section] <- sections(table, @table_lists, @table_optional),
          do: ["tables", label, section]
  end

  defp sections(entry, lists, optional) when is_map(entry) do
    lists = for key <- lists, not empty?(entry[key]), do: [key]
    lists ++ for key <- optional, entry[key] != nil, do: [key]
  end

  defp sections(_entry, _lists, _optional), do: []

  defp labelled(entries, label) when is_list(entries),
    do: entries |> Enum.with_index() |> Enum.map(fn {entry, i} -> {entry, label.(entry, i)} end)

  defp labelled(_entries, _label), do: []

  @doc """
  What a reader of the permission rules of the source `name` does not read,
  as sorted names and paths: the other top-level sections and sources, and
  in the source every section Authzura does not write, its customization,
  the computed field definitions and how many functions take the session.
  """
  @spec unread(map(), String.t()) :: [String.t()]
  def unread(doc, name) do
    {named, others} =
      doc["sources"]
      |> labelled(&source_label/2)
      |> Enum.split_with(fn {source, _label} -> match?(%{"name" => ^name}, source) end)

    sections = doc |> Map.drop(["version", "sources", "inherited_roles"]) |> present()

    inside =
      for {source, label} <- named, path <- unread_in(source), do: ["sources", label | path]

    (Enum.map(sections, &[&1]) ++
       Enum.map(others, fn {_, label} -> ["sources", label] end) ++ inside)
    |> Enum.map(&Enum.join(&1, "."))
    |> Enum.sort()
  end

  defp unread_in(source) do
    computed =
      for {table, label} <- labelled(source["tables"], &table_label/2),
          [section] <- sections(table, ["computed_fields"], []),
          do: ["tables", label, section]

    unsupported(source) ++
      sections(source, ["customization"], []) ++
      computed ++ session_functions(source["functions"])
  end

  defp session_functions(functions) when is_list(functions) do
    case Enum.count(functions, &session_argument?/1) do
      0 -> []
      count -> [["functions", "configuration", "session_argument (#{count} functions)"]]
    end
  end

  defp session_functions(_functions), do: []

  defp session_argument?(%{"configuration" => %{"session_argument" => name}}), do: name != nil
  defp session_argument?(_function), do: false

  @doc "The keys of a metadata document that Authzura reads or refuses unless empty."
  @spec top_level_keys() :: [String.t()]
  def top_level_keys,
    do: ["version", "sources", "inherited_roles", "__skipped_actions" | Map.keys(@empty_values)]

  @doc "The names of the top-level sections of `doc` that are not empty, sorted."
  @spec present(map()) :: [String.t()]
  def present(doc) do
    for {key, value} <- Enum.sort(doc),
        not empty?(value, Map.get(@empty_values, key, %{})),
        do: key
  end

  @doc "The path label of a source: its name, or its index."
  @spec source_label(term(), non_neg_integer()) :: String.t()
  def source_label(%{"name" => name}, _index) when is_binary(name) and name != "", do: name
  def source_label(_source, index), do: to_string(index)

  @doc "The path label of a table entry: `schema.name`, or its index."
  @spec table_label(term(), non_neg_integer()) :: String.t()
  def table_label(entry, index), do: object_label(entry, "table", index)

  @doc "The path label of an entry identified by a qualified object under `key`."
  @spec object_label(term(), String.t(), non_neg_integer()) :: String.t()
  def object_label(%{} = entry, key, index) do
    case Parse.identity(Map.get(entry, key)) do
      {:ok, ref} -> Metadata.label(ref)
      :error -> to_string(index)
    end
  end

  def object_label(_entry, _key, index), do: to_string(index)

  @doc false
  # A section the engine stores as empty: `nil`, `[]`, or a map whose values
  # are all `nil`.
  @spec empty?(term()) :: boolean()
  def empty?(value), do: empty?(value, %{})

  defp empty?(nil, _defaults), do: true
  defp empty?([], _defaults), do: true

  defp empty?(%{} = value, defaults),
    do:
      Enum.all?(value, fn {key, inner} ->
        inner == nil or Map.fetch(defaults, key) == {:ok, inner}
      end)

  defp empty?(_value, _defaults), do: false

  @spec refuse!(Parse.path(), :candidate | :stored) :: no_return()
  defp refuse!(path, side), do: Parse.fail!(:unsupported_section, path, nil, side)
end
