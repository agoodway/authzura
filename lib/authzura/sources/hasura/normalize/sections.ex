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

    doc |> Map.get("sources") |> each_named(&source_label/2, &check_source!(&1, &2, side))
    :ok
  end

  def check!(_doc, _side), do: :ok

  defp check_source!(source, label, side) when is_map(source) do
    path = ["sources", label]

    if Map.get(source, "kind") not in @postgres_kinds, do: refuse!(path ++ ["kind"], side)

    for key <- @source_lists,
        not empty?(Map.get(source, key), %{}),
        do: refuse!(path ++ [key], side)

    for key <- @source_optional, Map.get(source, key) != nil, do: refuse!(path ++ [key], side)

    source
    |> Map.get("tables")
    |> each_named(&table_label/2, &check_table!(&1, path ++ ["tables", &2], side))
  end

  defp check_source!(_source, _label, _side), do: :ok

  defp check_table!(table, path, side) when is_map(table) do
    for key <- @table_lists,
        not empty?(Map.get(table, key), %{}),
        do: refuse!(path ++ [key], side)

    for key <- @table_optional, Map.get(table, key) != nil, do: refuse!(path ++ [key], side)
    :ok
  end

  defp check_table!(_table, _path, _side), do: :ok

  defp each_named(entries, label, check) when is_list(entries) do
    entries
    |> Enum.with_index()
    |> Enum.each(fn {entry, i} -> check.(entry, label.(entry, i)) end)
  end

  defp each_named(_entries, _label, _check), do: :ok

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
