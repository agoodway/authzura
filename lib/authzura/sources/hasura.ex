defmodule Authzura.Sources.Hasura do
  @moduledoc """
  Loads select permissions and function execute grants from Hasura v2 metadata in `hdb_catalog`.

  The catalog is only ever read. Options:

    * `:repo` - the repo holding `hdb_catalog.hdb_metadata` (default under an instance: its repo)
    * `:source_name` - the Hasura source (default `"default"`)
    * `:max_retries` - retries when the source changes during a load (default 3)

  The instance sets `:data_repo` (the repo holding the data tables) to its
  own `:repo` and `:adapter` to its own `:adapter`, overwriting any value
  given here.

  Only `postgres` sources are supported; any other `kind` fails the load with
  a `:deny` diagnostic naming it.

  `hdb_catalog.hdb_metadata` must hold at most one row, with id 1, the rule
  the metadata writer follows. Anything else fails the load with an
  `Authzura.Sources.Hasura.Catalog.Error` (`:multiple_rows` or
  `:unexpected_row_id`). The query that returns the metadata document is
  neither logged nor in the repo's query telemetry.

  `load/1` returns the translated snapshot; like every source's, it is
  validated by the Store (`Authzura.Validator`) before it is published.

  ## Coherence

  The snapshot's version is `{{resource_version, digest}, fingerprint}`,
  where `digest` is the `md5` of the metadata document, computed in SQL: a
  document replaced without moving `resource_version` (a restore, a
  blue/green switch, a manual edit) is a new version too. When both repos
  are the same, one `REPEATABLE READ, READ ONLY` transaction reads the
  metadata and introspects, so the pair is consistent. When they differ, the
  metadata and the data are read in separate such transactions, and the full
  version is re-read outside both. If it changed, the load retries up to
  `:max_retries` times and then fails with `{:error, :unstable_source}`.
  """

  @behaviour Authzura.Source

  alias Authzura.Adapters.Postgres
  alias Authzura.{AST, Source}
  alias Authzura.Model.{Diagnostic, Snapshot}
  alias Authzura.Sources.Hasura.{BoolExp, Catalog, Metadata}
  alias Authzura.Sources.Hasura.Catalog.Reader
  alias Authzura.Validator

  @default_source "default"

  @typedoc "`resource_version` and the `md5` of the metadata document."
  @type metadata_version :: {integer(), String.t()}

  @typedoc "A snapshot version: the metadata's version and the tables' fingerprint."
  @type version :: {metadata_version(), binary()}

  @typep config :: %{
           repo: module(),
           data_repo: module(),
           source_name: String.t(),
           adapter: module(),
           max_retries: non_neg_integer(),
           before_verify: (non_neg_integer() -> term()) | nil
         }

  @doc "Loads a coherent snapshot. See the moduledoc."
  @impl true
  @spec load(keyword()) :: {:ok, Snapshot.t()} | {:error, term()}
  def load(opts) do
    cfg = config(opts)

    with {:ok, loaded} <-
           Source.consistent(cfg, fn -> Reader.metadata(cfg.repo) end, &read_data(cfg, &1), fn ->
             current_version(cfg)
           end) do
      {:ok, snapshot(cfg, loaded)}
    end
  end

  @doc """
  Builds the validated snapshot a candidate metadata document `json` would
  give, without reading or writing `hdb_catalog`.

  The data tables are introspected from `:data_repo` in one read-only
  transaction, then translated and validated exactly as `load/1` does. The
  version is `{:candidate, md5}`, the lowercase hex `md5` of the bytes a
  write stores for `json` (its `Jason` encoding), so it equals the stored
  `md5(metadata::text)` once `json` is written. Options: `:data_repo` (required), `:transaction`
  (see below), `:source_name` (default `"default"`) and `:adapter` (default
  `Authzura.Adapters.Postgres`).

  It returns `{:ok, snapshot}` even when `snapshot.diagnostics` holds `deny`
  diagnostics; the caller decides whether a deny refuses the document.
  `{:error, reason}` means the document could not be checked at all.

  `:transaction` picks where the introspection runs. `:own` (default) opens
  the read-only snapshot above. `:current` runs on the caller's connection
  and transaction, with no `SET TRANSACTION`, so tables the caller created
  earlier in that transaction are visible; it raises `ArgumentError` when
  `:data_repo` is not in a transaction. Any other `:transaction` value raises
  `ArgumentError`. With `:current`, the caller owns the rollback after an
  error.
  """
  @spec check_document(map(), keyword()) :: {:ok, Snapshot.t()} | {:error, term()}
  def check_document(json, opts) when is_map(json) do
    data_repo = Keyword.fetch!(opts, :data_repo)
    name = Keyword.get(opts, :source_name, @default_source)
    adapter = Keyword.get(opts, :adapter, Postgres)
    cfg = %{data_repo: data_repo, source_name: name, adapter: adapter}
    transaction = Keyword.get(opts, :transaction, :own)

    with {:ok, %{tables: tables, fks: fks}} <-
           Source.in_transaction(transaction, data_repo, fn ->
             introspect_document(cfg, json)
           end) do
      version = {:candidate, md5_hex(json)}

      {:ok,
       json
       |> build_snapshot(name, tables, fks, adapter, version)
       |> Validator.validate(adapter)}
    end
  end

  @doc false
  # The stored metadata document, the validated snapshot of its source `name`
  # and what that source declares, read in the caller's transaction. Reading
  # the baseline refuses a document that does not read back as it is stored.
  @spec load_current_transaction(module(), String.t()) ::
          {:ok, map(), Snapshot.t(), %{tables: list(), relationships: list()}} | {:error, term()}
  def load_current_transaction(repo, name) do
    with {:ok, _exact} <- Catalog.baseline(repo),
         {:ok, {json, _version}} <- Reader.metadata(repo),
         {:ok, tables} <- Metadata.tracked_tables(json, name),
         {:ok, snapshot} <-
           check_document(json, data_repo: repo, transaction: :current, source_name: name) do
      {:ok, json, snapshot,
       %{tables: tables, relationships: Metadata.declared_relationships(json, name)}}
    end
  end

  defp md5_hex(json),
    do: :md5 |> :crypto.hash(Catalog.encode(json)) |> Base.encode16(case: :lower)

  @doc false
  # The source name every caller falls back to when none is given or configured.
  @spec default_source() :: String.t()
  def default_source, do: @default_source

  @doc "Reads `{{resource_version, digest}, fingerprint}` outside any transaction, with no cache."
  @spec version(keyword()) :: {:ok, version()} | {:error, term()}
  def version(opts), do: opts |> config() |> current_version()

  @doc """
  Reads `{{resource_version, digest}, fingerprint}` outside any
  transaction, like `version/1`, and returns the cache for the next call.

  The tracked tables (what the fingerprint covers) change only with the
  metadata. So the cache is `{{resource_version, digest}, kind, tables}`:
  while the pair is unchanged, a poll reads only it and the fingerprint,
  never parsing the metadata document. The fingerprint is
  computed on every call, since it is what detects DDL. Errors return no
  cache.
  """
  @impl true
  @spec version(keyword(), cache) :: {:ok, version(), cache} | {:error, term()}
        when cache: {metadata_version(), term(), [{String.t(), String.t()}]} | nil
  def version(opts, cache), do: opts |> config() |> cached_version(cache)

  @doc "Parses an input filter with `BoolExp.parse/3` in `:input` mode."
  @impl true
  @spec parse_input(map(), map()) :: {:ok, AST.t()} | {:error, [{[String.t()], term()}]}
  def parse_input(json, ctx), do: BoolExp.parse(json, :input, ctx)

  @spec config(keyword()) :: config()
  defp config(opts) do
    repo = Keyword.fetch!(opts, :repo)

    %{
      repo: repo,
      data_repo: Keyword.get(opts, :data_repo, repo),
      source_name: Keyword.get(opts, :source_name, @default_source),
      adapter: Keyword.get(opts, :adapter, Postgres),
      max_retries: Keyword.get(opts, :max_retries, 3),
      before_verify: Keyword.get(opts, :before_verify)
    }
  end

  # Loading.

  defp read_data(cfg, {json, version}) do
    with {:ok, data} <- introspect_document(cfg, json), do: {:ok, {{json, version}, data}}
  end

  # The tracked tables of `json`'s source, introspected, with their fingerprint.
  defp introspect_document(%{data_repo: data_repo, adapter: adapter, source_name: name}, json) do
    with {:ok, refs} <- tracked_tables(json, name),
         {:ok, tables, fks} <- adapter.introspect(data_repo, refs),
         {:ok, fingerprint} <- adapter.fingerprint(data_repo, refs) do
      {:ok, %{tables: tables, fks: fks, fingerprint: fingerprint}}
    end
  end

  defp tracked_tables(json, name) do
    with {:ok, kind} <- Metadata.source_kind(json, name),
         :ok <- ensure_postgres(kind, name) do
      Metadata.tracked_tables(json, name)
    end
  end

  defp ensure_postgres("postgres", _name), do: :ok

  defp ensure_postgres(kind, name),
    do: {:error, {:unsupported_source_kind, kind, [unsupported_kind(name, kind)]}}

  defp unsupported_kind(name, kind),
    do: %Diagnostic{severity: :deny, path: [name], reason: {:unsupported_source_kind, kind}}

  defp snapshot(%{source_name: name, adapter: adapter}, %{
         metadata: {json, resource_version},
         tables: tables,
         fks: fks,
         fingerprint: fingerprint
       }),
       do: build_snapshot(json, name, tables, fks, adapter, {resource_version, fingerprint})

  @doc false
  # The snapshot assembly shared by `load/1` and the sandboxed test fixture:
  # relationship, permission and function-grant translation over
  # already-introspected tables. Validation is the Store's job (`Authzura.Validator`).
  @spec build_snapshot(term(), String.t(), Metadata.tables(), [map()], module(), term()) ::
          Snapshot.t()
  def build_snapshot(json, source_name, tables, fks, adapter, version) do
    {tables, relationship_diagnostics} =
      Metadata.resolve_relationships(json, source_name, tables, fks)

    {permissions, diagnostics} = Metadata.translate(json, source_name, tables, adapter)
    {functions, function_diagnostics} = Metadata.translate_functions(json, source_name)

    %Snapshot{
      version: version,
      tables: tables,
      permissions: Map.new(permissions, &{{&1.role, &1.table, &1.operation}, &1}),
      functions: functions,
      diagnostics: relationship_diagnostics ++ diagnostics ++ function_diagnostics
    }
  end

  # Version.

  defp current_version(cfg) do
    with {:ok, version, _cache} <- cached_version(cfg, nil), do: {:ok, version}
  end

  defp cached_version(%{data_repo: data_repo, adapter: adapter, source_name: name} = cfg, cache) do
    with {:ok, {resource_version, kind, refs} = source} <- version_source(cfg, cache),
         :ok <- ensure_postgres(kind, name),
         {:ok, fingerprint} <- adapter.fingerprint(data_repo, refs) do
      {:ok, {resource_version, fingerprint}, source}
    end
  end

  # A cache for the current resource_version is reused; anything else reads
  # the tracked tables again.
  defp version_source(%{repo: repo, source_name: name}, nil),
    do: Reader.version_source(repo, name)

  defp version_source(%{repo: repo, source_name: name}, {cached, _kind, _refs} = cache) do
    case Reader.resource_version(repo) do
      {:ok, ^cached} -> {:ok, cache}
      {:ok, _other} -> Reader.version_source(repo, name)
      {:error, _reason} = error -> error
    end
  end
end
