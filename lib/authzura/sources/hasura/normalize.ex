defmodule Authzura.Sources.Hasura.Normalize do
  @moduledoc false

  # Turns a metadata document read by `Authzura.Sources.Hasura.Project` into the
  # document Hasura v2.50.1 stores in `hdb_catalog.hdb_metadata`, for the
  # sections Authzura writes.
  #
  # The engine stores `toJSON` of its parsed metadata
  # (`server/src-lib/Hasura/RQL/Types/Metadata.hs:505-562`), so this is a port of
  # both halves: the parser fills in defaults and expands short forms, and the
  # serializer prunes empty values and sorts. Parsing is also the structural
  # check the engine applies, so a document it would reject is refused here
  # with the path of the offending key.
  #
  # Supported content is `version`, `inherited_roles`, and Postgres `sources`
  # with their tables, relationships, permissions, computed fields and
  # functions. Every other section must be absent or empty, in the candidate
  # and in the stored baseline, or the document is refused. `actions`,
  # `custom_types` and `__skipped_actions` pass through unchanged.
  #
  # The result is plain maps and lists with string keys, `jsonb`-equal to what
  # the engine would store, with one exception. The engine stores an inherited
  # role's `role_set` and a source's `connection_set` as `HashSet`s, in the
  # hash order of their text, which this port does not compute. They keep the
  # input order, deduplicated, unless the stored baseline holds the same
  # members: then they keep its order, so a document the engine stored
  # normalizes to itself. The engine reads either order as the same set.
  # A select permission's `query_root_fields` and `subscription_root_fields`
  # are `HashSet`s too, written in the engine's observed hash order, and
  # likewise keep the stored order of the same members.
  #
  # Normalizing is idempotent, `document(doc, b) == {:ok, n}` implies
  # `document(n, b) == {:ok, n}`, except where the engine's own parse and
  # serialize is not a fixed point. The engine stores these differently on a
  # second pass, and so does this port:
  #
  #   * a pool `connection_lifetime: 0` is dropped on the first pass, and the
  #     absent key reads as the 600 second default on the second
  #     (`parseConnLifeTime`, `Hasura/Server/Utils.hs:180-184`);
  #   * a table `configuration` that differs from `emptyTableConfig` only by
  #     `column_config` entries without a custom name or comment, such as
  #     `{"id": {}}`, is stored as three empty maps on the first pass and
  #     dropped as empty on the second (`Hasura/Table/Cache.hs:851-853,924-937`).

  import Authzura.Sources.Hasura.Normalize.Parse

  alias Authzura.Sources.Hasura.Normalize.{Error, Parse, Sections, Source}

  @inherited_role_keys ~w(role_name role_set)

  @doc """
  Refuses a key that no parser of `document` reads, and any key that is not
  a string, naming the place and never the key. The engine ignores a key it
  does not know, so a rule that holds one can read tighter than it is, and
  `document/2` would drop it without a word. `side` marks the error `:stored`
  or `:candidate`.
  """
  @spec known_keys(term(), Error.side()) :: :ok | {:error, Error.t()}
  def known_keys(document, side) do
    case Parse.run(fn -> document_keys!(document) end) do
      {:ok, :ok} -> :ok
      {:error, %Error{} = error} -> {:error, %{error | side: side}}
    end
  end

  defp document_keys!(document) when is_map(document) do
    string_keys!(Map.delete(document, "sources"), [])
    known_keys!(document, Sections.top_level_keys(), [], "the document")

    for role <- maps(Map.get(document, "inherited_roles")),
        do: known_keys!(role, @inherited_role_keys, ["inherited_roles"], "an inherited role")

    for {source, i} <- document |> Map.get("sources") |> maps() |> Enum.with_index(),
        do: Source.known_keys!(source, ["sources", Sections.source_label(source, i)])

    :ok
  end

  defp document_keys!(_document), do: :ok

  @doc """
  Normalizes `candidate`. `baseline` is the stored document, or `nil` when
  nothing is stored. It is scanned for unsupported sections, which are
  refused with `side: :stored`, and lends its order to a `role_set` or
  `connection_set` with the same members (see the module comments).

  Idempotent except for the two engine-faithful cases in the module
  comments: a pool `connection_lifetime: 0` and a table
  `column_config` holding only empty entries.
  """
  @spec document(map(), map() | nil) :: {:ok, map()} | {:error, Error.t()}
  def document(candidate, baseline) do
    Parse.run(fn ->
      Sections.check!(candidate, :candidate)
      Sections.check!(baseline, :stored)
      normalized = candidate |> object!([]) |> top_level!() |> keep_stored_order(baseline)
      with {:error, error} <- known_keys(candidate, :candidate), do: raise(error)
      normalized
    end)
  end

  # `FromJSON Metadata` (`Metadata.hs:168-209`) and `metadataToOrdJSON`
  # (`Metadata.hs:505-559`): `version` and `sources` always, the rest only
  # when non-empty. Unsupported sections were refused unless empty, so they
  # serialize to nothing.
  defp top_level!(doc) do
    # Only version 3 is accepted from storage (`Metadata.hs:170-174`).
    required!(doc, "version", [], &enum!(&1, &2, [3]))

    %{
      "version" => 3,
      "sources" => optional(doc, "sources", [], &sources!/2, [])
    }
    |> put_non_empty(
      "inherited_roles",
      optional(doc, "inherited_roles", [], &inherited_roles!/2, [])
    )
    |> pass_through(doc)
  end

  # `oMapFromL getSourceName` (`Metadata.hs:177`): a later source with the
  # same name replaces an earlier one. Sorted by `SourceName`, whose derived
  # `Ord` puts `SNDefault` before every named source
  # (`Hasura/RQL/Types/Common.hs:234-237`, `Serialization.hs:111-120`).
  defp sources!(sources, _path) when is_list(sources) do
    sources
    |> Enum.with_index()
    |> Enum.map(fn {source, i} -> Source.parse!(source, i) end)
    |> last_wins_sorted(&source_key(&1["name"]))
  end

  defp sources!(_sources, path), do: invalid!(path, "expected a list")

  @doc false
  # The engine's source order key: `default` first, then by name.
  @spec source_key(String.t()) :: {boolean(), String.t()}
  def source_key(name), do: {name != "default", name}

  # `FromJSON Role` (`Hasura/Authentication/Role.hs:102-104`), names unique
  # (`parseListAsMap`, `Common.hs:323-327`), sorted by `role_name`
  # (`Serialization.hs:452-460`). `role_set` is a `HashSet`: duplicates
  # collapse; `keep_stored_order/2` settles its order.
  defp inherited_roles!(roles, path),
    do: named_list!(roles, path, &inherited_role!/2, "role_name", "inherited role")

  defp inherited_role!(value, path) do
    object = object!(value, path)

    %{
      "role_name" => required!(object, "role_name", path, &non_empty!/2),
      "role_set" => required!(object, "role_set", path, &role_set!/2)
    }
  end

  defp role_set!(roles, path), do: roles |> list!(path, &non_empty!/2) |> Enum.uniq()

  # A `role_set`, `connection_set` or select root field set with the members
  # of the stored one takes the stored (engine hash) order.
  defp keep_stored_order(normalized, %{} = baseline) do
    roles = stored_sets(Map.get(baseline, "inherited_roles"), "role_name", &role_set/1)
    sources = stored_sets(Map.get(baseline, "sources"), "name", &connection_set/1)
    selects = stored_selects(baseline)

    normalized
    |> roles_order(roles)
    |> Map.update!("sources", fn list ->
      Enum.map(list, &(&1 |> source_order(sources) |> selects_order(selects)))
    end)
  end

  defp keep_stored_order(normalized, _baseline), do: normalized

  defp stored_sets(entries, key, set) when is_list(entries),
    do: for(%{^key => name} = entry <- entries, into: %{}, do: {name, set.(entry)})

  defp stored_sets(_entries, _key, _set), do: %{}

  defp role_set(%{"role_set" => set}), do: set
  defp role_set(_role), do: nil

  defp connection_set(%{"configuration" => %{"connection_set" => set}}), do: set
  defp connection_set(_source), do: nil

  defp roles_order(%{"inherited_roles" => roles} = normalized, stored) do
    ordered =
      Enum.map(roles, fn %{"role_name" => name, "role_set" => set} = role ->
        %{role | "role_set" => stored_order(set, stored[name])}
      end)

    %{normalized | "inherited_roles" => ordered}
  end

  defp roles_order(normalized, _stored), do: normalized

  defp source_order(%{"configuration" => %{"connection_set" => set} = config} = source, stored) do
    ordered = stored_order(set, stored[source["name"]])
    %{source | "configuration" => %{config | "connection_set" => ordered}}
  end

  defp source_order(source, _stored), do: source

  # `{source, schema, table, role} => select permission` of the baseline.
  defp stored_selects(%{"sources" => sources}) when is_list(sources) do
    for %{"name" => source, "tables" => tables} when is_list(tables) <- sources,
        %{"table" => %{"schema" => schema, "name" => name}, "select_permissions" => perms}
        when is_list(perms) <- tables,
        %{"role" => role, "permission" => %{} = permission} <- perms,
        into: %{},
        do: {{source, schema, name, role}, permission}
  end

  defp stored_selects(_baseline), do: %{}

  defp selects_order(%{"name" => source, "tables" => tables} = entry, stored),
    do: %{entry | "tables" => Enum.map(tables, &table_selects_order(&1, source, stored))}

  defp table_selects_order(
         %{"table" => %{"schema" => schema, "name" => name}, "select_permissions" => perms} =
           table,
         source,
         stored
       ) do
    ordered =
      Enum.map(perms, fn %{"role" => role, "permission" => permission} = perm ->
        kept = Map.get(stored, {source, schema, name, role}, %{})
        %{perm | "permission" => root_fields_order(permission, kept)}
      end)

    %{table | "select_permissions" => ordered}
  end

  defp table_selects_order(table, _source, _stored), do: table

  defp root_fields_order(permission, stored) do
    Enum.reduce(["query_root_fields", "subscription_root_fields"], permission, fn key, acc ->
      root_field_order(acc, key, stored)
    end)
  end

  defp root_field_order(permission, key, stored) when is_map_key(permission, key),
    do: Map.update!(permission, key, &stored_order(&1, Map.get(stored, key)))

  defp root_field_order(permission, _key, _stored), do: permission

  defp stored_order(set, stored) when is_list(stored) and length(set) == length(stored),
    do: if(Enum.sort(set) == Enum.sort(stored), do: stored, else: set)

  defp stored_order(set, _stored), do: set

  # `actions` and `custom_types` are not built here; when present they are
  # copied unchanged, as is the reader's `__skipped_actions` marker.
  defp pass_through(normalized, doc) do
    normalized
    |> put_non_empty("actions", Map.get(doc, "actions"))
    |> put_custom_types(Map.get(doc, "custom_types"))
    |> put_present("__skipped_actions", Map.get(doc, "__skipped_actions"))
  end

  # `customTypesToOrdJSON` drops `emptyCustomTypes`
  # (`Serialization.hs:510-512`, `Hasura/RQL/Types/CustomTypes.hs:108`).
  defp put_custom_types(normalized, %{} = types) do
    if Enum.all?(types, fn {_key, value} -> value in [nil, []] end),
      do: normalized,
      else: Map.put(normalized, "custom_types", types)
  end

  defp put_custom_types(normalized, types), do: put_present(normalized, "custom_types", types)
end
