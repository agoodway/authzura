defmodule Authzura.Sources.Hasura.Catalog do
  @moduledoc false
  # Reads and writes `hdb_catalog.hdb_metadata` the way the Hasura engine
  # does, without a Hasura server.
  #
  # `baseline/2` reads the current state. `write/4` then stores a document in
  # one transaction: it creates the catalog when the schema is missing or
  # holds none of the catalog's objects, rechecks the catalog version and the
  # baseline under locks, upserts the row with the engine's optimistic version
  # check, and notifies a running engine through `hdb_schema_notifications`. A
  # dry run takes no lock and writes nothing.

  import Ecto.Query, only: [from: 2, lock: 2]

  alias Authzura.Source
  alias Authzura.Sources.Hasura.Catalog.{Baseline, Error}
  alias Authzura.Util

  @catalog_version "48"
  @lock_timeout "5s"
  @initialise_path Path.join([__DIR__, "catalog", "initialise.sql"])
  @external_resource @initialise_path
  @initialise_sql File.read!(@initialise_path)

  # Every named object `initialise.sql` creates in `hdb_catalog`.
  @objects %{
    tables: ~w(hdb_version hdb_metadata hdb_action_log hdb_cron_events
      hdb_cron_event_invocation_logs hdb_scheduled_events
      hdb_scheduled_event_invocation_logs hdb_schema_notifications),
    indexes: ~w(hdb_version_one_row hdb_cron_event_status hdb_cron_events_unique_scheduled
      hdb_cron_event_invocation_event_id hdb_scheduled_event_status),
    functions: ~w(gen_hasura_uuid)
  }

  @version_sql "INSERT INTO hdb_catalog.hdb_version (version, upgraded_on) VALUES ('#{@catalog_version}', now())"

  # The states in which the write creates the catalog.
  @bootstrap_states [:no_schema, :empty_schema]

  @metadata_table_sql """
  SELECT EXISTS (
    SELECT FROM pg_catalog.pg_class
    WHERE oid = to_regclass('hdb_catalog.hdb_metadata') AND relkind IN ('r', 'p')
  )
  """

  # Whether `hdb_catalog` holds an object under a name the bootstrap needs:
  # any relation ($1), a type named as a table ($2, since a table makes a type
  # of its name) or a function of any signature ($3).
  @collision_sql """
  SELECT EXISTS (
      SELECT FROM pg_catalog.pg_class
      WHERE relnamespace = to_regnamespace('hdb_catalog') AND relname = ANY ($1::text[])
    ) OR EXISTS (
      SELECT FROM pg_catalog.pg_type
      WHERE typnamespace = to_regnamespace('hdb_catalog') AND typname = ANY ($2::text[])
    ) OR EXISTS (
      SELECT FROM pg_catalog.pg_proc
      WHERE pronamespace = to_regnamespace('hdb_catalog') AND proname = ANY ($3::text[])
    )
  """

  # Unique violations a concurrent bootstrap raises: the schema itself, the
  # catalog's function, a catalog table's type or relation name, or the
  # catalog's own indexes.
  @bootstrap_constraint ~r/^(pg_namespace_|pg_proc_proname_args_nsp|pg_type_typname_nsp|pg_class_relname_nsp|hdb_)/

  @upsert_sql """
  INSERT INTO hdb_catalog.hdb_metadata (id, metadata) VALUES (1, $1::text::json)
  ON CONFLICT (id) DO UPDATE SET metadata = $1::text::json,
    resource_version = hdb_catalog.hdb_metadata.resource_version + 1
    WHERE hdb_catalog.hdb_metadata.resource_version = $2
  RETURNING resource_version
  """

  @insert_sql """
  INSERT INTO hdb_catalog.hdb_metadata (id, metadata) VALUES (1, $1::text::json)
  ON CONFLICT (id) DO NOTHING
  RETURNING resource_version
  """

  @notify_sql """
  INSERT INTO hdb_catalog.hdb_schema_notifications
    (id, notification, resource_version, instance_id, updated_at)
  VALUES (1, $1::text::json, $2, $3::uuid, now())
  ON CONFLICT (id) DO UPDATE SET notification = EXCLUDED.notification,
    resource_version = EXCLUDED.resource_version,
    instance_id = EXCLUDED.instance_id,
    updated_at = EXCLUDED.updated_at
  """

  @doc """
  The exact bytes stored for `document`: its `Jason` encoding, passed as
  text, so the stored `md5(metadata::text)` is the `md5` of these bytes
  whatever JSON library the repo's Postgrex types use.
  """
  @spec encode(map()) :: String.t()
  def encode(document), do: Jason.encode!(document)

  @doc "The `hdb_version` the writer creates and accepts."
  @spec version() :: String.t()
  def version, do: @catalog_version

  @doc "The names of the tables, indexes and functions the bootstrap creates in `hdb_catalog`."
  @spec objects() :: %{tables: [String.t()], indexes: [String.t()], functions: [String.t()]}
  def objects, do: @objects

  @doc """
  Reads the catalog state, as the engine does (all rows).

  A schema that holds none of the catalog's objects is `:empty_schema`,
  whatever else it holds. Returns an error for a partial catalog (no
  `hdb_metadata`, but an object under another of the catalog's names), a
  catalog at a foreign `hdb_version`, more than one `hdb_metadata` row, or a
  sole row whose id is not 1. A catalog with `hdb_metadata` but no
  `hdb_version` table is accepted; one with no row is not.

  With `lock: true`, inside a transaction, a catalog that has `hdb_metadata` is
  read under `FOR SHARE` locks on its `hdb_version` rows and then an `EXCLUSIVE`
  lock on that table, held to the end of the transaction: no writer changes or
  adds a row after the read, a second locking reader waits for this one, and
  plain reads are not blocked. The locks are taken in the order `write/4` takes
  them (versions, then `hdb_metadata`). The wait obeys the `lock_timeout`
  (`:locked` past it). A catalog that is created has nothing to lock.
  """
  @spec baseline(module(), keyword()) :: {:ok, Baseline.t()} | {:error, Error.t()}
  def baseline(repo, opts \\ []) do
    case catalog_state(repo) do
      {:ok, state} -> baseline(repo, state, Keyword.get(opts, :lock, false))
      {:error, %Error{kind: :partial_catalog} = partial} -> foreign_or(repo, partial)
    end
  end

  # `EXCLUSIVE` conflicts with itself and with the row lock and the writes of
  # `write/4`, so two creating baselines and a baseline beside a writer never
  # each hold what the other waits for, as two `SHARE` holders would.
  defp baseline(repo, :ready, true) do
    prior = set_lock_timeout(repo, :inherit)

    with {:ok, versions} <- read_versions(repo, :ready, :share),
         :ok <- check_versions(versions),
         :ok <- lock_metadata(repo),
         {:ok, baseline} <- read_rows(repo, :ready, versions) do
      put_lock_timeout(repo, prior)
      {:ok, baseline}
    end
  rescue
    # The expired wait aborts the transaction, which the caller rolls back.
    error in Postgrex.Error -> locked_or_raise(error, __STACKTRACE__)
  end

  defp baseline(repo, state, _lock) do
    with {:ok, versions} <- read_versions(repo, state, :unlocked),
         :ok <- check_versions(versions) do
      read_rows(repo, state, versions)
    end
  end

  defp lock_metadata(repo) do
    query(repo, "LOCK TABLE hdb_catalog.hdb_metadata IN EXCLUSIVE MODE", [])
    :ok
  end

  defp locked_or_raise(%Postgrex.Error{postgres: %{code: :lock_not_available}}, _trace),
    do: {:error, %Error{kind: :locked}}

  defp locked_or_raise(error, trace), do: reraise(error, trace)

  # A catalog of another engine generation has no `hdb_metadata` either; its
  # version says what it is, which the partial catalog hides.
  defp foreign_or(repo, partial) do
    with {:ok, [_ | _] = versions} <- read_versions(repo, :ready, :unlocked),
         :ok <- check_versions(versions) do
      {:error, partial}
    else
      {:error, %Error{}} = error -> error
      {:ok, _no_versions} -> {:error, partial}
    end
  end

  # `hdb_version` is a table with a `version` column, not another object of
  # that name.
  defp version_table?(repo) do
    [[found]] =
      query(
        repo,
        """
        SELECT EXISTS (
          SELECT FROM pg_catalog.pg_attribute a
          JOIN pg_catalog.pg_class c ON c.oid = a.attrelid
          WHERE a.attrelid = to_regclass('hdb_catalog.hdb_version')
            AND c.relkind IN ('r', 'p') AND a.attname = 'version'
            AND a.attnum > 0 AND NOT a.attisdropped
        )
        """,
        []
      )

    found
  end

  @doc """
  Writes `document` against `baseline`.

  Options:

    * `:dry_run` - compare `document` with the stored row, without a lock or
      a write, and return `:would_apply` or `:unchanged`
    * `:sources` - source names for the notification payload (default: the
      names of `document`'s sources)
    * `:lock_timeout` - the write's `lock_timeout` (default `"5s"`), or
      `:inherit` to keep a `lock_timeout` the enclosing transaction or the
      session set, applying the `"5s"` default only when none is set. The
      value in force before the write is put back after it, so an enclosing
      transaction's later commands are unaffected
    * `:before_write` - a function called just before the write transaction

  Returns the outcome and the resource version stored (or, for a dry run
  that would apply, the version a write would store).
  """
  @spec write(module(), map(), Baseline.t(), keyword()) ::
          {:ok, :unchanged | :applied | :would_apply, pos_integer()}
          | {:error, Error.t()}
  def write(repo, document, %Baseline{} = baseline, opts \\ []) do
    encoded = encode(document)

    if Keyword.get(opts, :dry_run, false),
      do: dry_run(repo, encoded, baseline),
      else: write_transaction(repo, {document, encoded}, baseline, opts)
  end

  defp dry_run(_repo, _encoded, %Baseline{resource_version: :absent}),
    do: {:ok, :would_apply, 1}

  defp dry_run(repo, encoded, %Baseline{resource_version: version}) do
    if unchanged?(repo, encoded),
      do: {:ok, :unchanged, version},
      else: {:ok, :would_apply, version + 1}
  end

  defp source_names(document),
    do: for(%{"name" => name} <- Map.get(document, "sources", []), do: name)

  defp write_transaction(repo, {document, encoded}, baseline, opts) do
    sources = Keyword.get_lazy(opts, :sources, fn -> source_names(document) end)
    lock_timeout = Keyword.get(opts, :lock_timeout, @lock_timeout)
    if before_write = Keyword.get(opts, :before_write), do: before_write.()

    result =
      repo.transaction(fn ->
        prior = set_lock_timeout(repo, lock_timeout)
        written = write_locked(repo, encoded, baseline, sources)
        put_lock_timeout(repo, prior)
        written
      end)

    case result do
      {:ok, {outcome, version}} -> {:ok, outcome, version}
      {:error, %Error{} = error} -> {:error, error}
    end
  end

  # Sets the write's `lock_timeout` and returns the value it replaced, which
  # the write puts back: `set_config(..., true)` lasts until the outermost
  # transaction ends, so an enclosing transaction (a migration) would
  # otherwise keep it for its later commands. `:inherit` keeps a setting the
  # enclosing transaction or the session made and applies the default only
  # when `lock_timeout` is `0` (none), so a write never waits forever behind
  # another writer's row lock.
  defp set_lock_timeout(repo, :inherit), do: set_lock_timeout(repo, @lock_timeout, false)
  defp set_lock_timeout(repo, lock_timeout), do: set_lock_timeout(repo, lock_timeout, true)

  defp set_lock_timeout(repo, lock_timeout, replace?) do
    [[prior]] = query(repo, "SELECT current_setting('lock_timeout')", [])
    if replace? or prior == "0", do: put_lock_timeout(repo, lock_timeout)
    prior
  end

  defp put_lock_timeout(repo, lock_timeout),
    do: query(repo, "SELECT set_config('lock_timeout', $1, true)", [lock_timeout])

  # The body of `write/4`'s transaction: an error rolls back.
  defp write_locked(repo, encoded, baseline, sources) do
    with :ok <- bootstrap(repo, baseline),
         :ok <- recheck_versions(repo, baseline),
         :ok <- recheck(repo, baseline),
         {:ok, outcome, version} <- store(repo, encoded, baseline, sources) do
      {outcome, version}
    else
      {:error, %Error{} = error} -> repo.rollback(error)
    end
  rescue
    error in Postgrex.Error -> rollback_locked(repo, error, __STACKTRACE__)
  end

  # `lock_timeout` expired waiting for another writer's lock.
  defp rollback_locked(repo, error, trace) do
    {:error, %Error{} = locked} = locked_or_raise(error, trace)
    repo.rollback(locked)
  end

  defp catalog_state(repo) do
    case query(repo, "SELECT to_regnamespace('hdb_catalog') IS NOT NULL", []) do
      [[false]] -> {:ok, :no_schema}
      [[true]] -> ready_state(repo)
    end
  end

  # `hdb_metadata` counts only as a table, plain or partitioned: any other
  # relation of that name is a collision.
  defp ready_state(repo) do
    case query(repo, @metadata_table_sql, []) do
      [[true]] -> {:ok, :ready}
      [[false]] -> empty_state(repo)
    end
  end

  defp empty_state(repo) do
    %{tables: tables, indexes: indexes, functions: functions} = @objects

    case query(repo, @collision_sql, [tables ++ indexes, tables, functions]) do
      [[false]] -> {:ok, :empty_schema}
      [[true]] -> {:error, %Error{kind: :partial_catalog}}
    end
  end

  # The sorted `hdb_version` rows, or `nil` when there is no such object;
  # an object of that name that is not a table with a `version` column is a
  # partial catalog.
  defp read_versions(_repo, state, _lock) when state in @bootstrap_states, do: {:ok, nil}

  defp read_versions(repo, :ready, lock) do
    case query(repo, "SELECT to_regclass('hdb_catalog.hdb_version') IS NOT NULL", []) do
      [[false]] ->
        {:ok, nil}

      [[true]] ->
        if version_table?(repo),
          do: {:ok, rows_of_versions(repo, lock)},
          else: {:error, %Error{kind: :partial_catalog}}
    end
  end

  defp rows_of_versions(repo, lock) do
    from(v in "hdb_version", prefix: "hdb_catalog", select: v.version)
    |> versions_lock(lock)
    |> repo.all(quiet([]))
    |> Enum.sort()
  end

  defp versions_lock(query, :unlocked), do: query
  defp versions_lock(query, :share), do: lock(query, "FOR SHARE")

  defp check_versions(nil), do: :ok
  defp check_versions([]), do: {:error, foreign_version("none")}

  defp check_versions(versions) do
    case Enum.reject(versions, &(&1 == @catalog_version)) do
      [] -> :ok
      [found | _] -> {:error, foreign_version(found)}
    end
  end

  defp foreign_version(found),
    do: %Error{kind: :foreign_catalog_version, expected: @catalog_version, actual: found}

  defp read_rows(_repo, state, versions) when state in @bootstrap_states,
    do:
      {:ok,
       %Baseline{
         state: state,
         document: nil,
         resource_version: :absent,
         catalog_versions: versions
       }}

  defp read_rows(repo, :ready, versions) do
    rows =
      repo.all(
        from(m in "hdb_metadata",
          prefix: "hdb_catalog",
          select: [
            m.id,
            fragment("?::text", m.metadata),
            m.resource_version,
            fragment("md5(?::text)", m.metadata)
          ]
        ),
        quiet([])
      )

    with {:ok, row} <- sole_row(rows),
         {:ok, document, version, digest} <- exact_row(repo, row) do
      {:ok,
       %Baseline{
         state: :ready,
         document: document,
         resource_version: version,
         digest: digest,
         catalog_versions: versions
       }}
    end
  end

  # The document of the stored row, read as text and checked in Elixir before
  # PostgreSQL casts it to `jsonb`, which keeps the last of a repeated key,
  # refuses `\u0000` and rounds long decimals. A row that does not read back
  # the way it is stored is refused, because a write would change it.
  defp exact_row(_repo, nil), do: {:ok, nil, :absent, nil}

  defp exact_row(repo, [_id, text, version, digest]) do
    with {:ok, document} <- decode(text),
         :ok <- reads_exactly(repo, text, document) do
      {:ok, document, version, digest}
    end
  end

  defp decode(text) do
    case Jason.decode(text, objects: :ordered_objects) do
      {:ok, value} -> plain(value, [])
      {:error, %Jason.DecodeError{}} -> {:error, %Error{kind: :inexact_document}}
    end
  end

  # The value with every object a map, or the first repeated key or `\u0000`.
  defp plain(%Jason.OrderedObject{values: pairs}, path) do
    with :ok <- distinct(Enum.map(pairs, &elem(&1, 0)), path),
         {:ok, entries} <- Util.map_ok(pairs, &plain_pair(&1, path)) do
      {:ok, Map.new(entries)}
    end
  end

  defp plain(values, path) when is_list(values) do
    values
    |> Enum.with_index()
    |> Util.map_ok(fn {value, index} -> plain(value, path ++ [to_string(index)]) end)
  end

  defp plain(value, path) when is_binary(value),
    do: with(:ok <- text(value, path), do: {:ok, value})

  defp plain(value, _path), do: {:ok, value}

  defp plain_pair({key, value}, path) do
    with :ok <- text(key, path),
         {:ok, value} <- plain(value, path ++ [key]),
         do: {:ok, {key, value}}
  end

  defp distinct(keys, path) do
    case keys -- Enum.uniq(keys) do
      [] -> :ok
      [_key | _] -> {:error, %Error{kind: :repeated_key, actual: location(path)}}
    end
  end

  defp text(value, path) do
    if String.contains?(value, <<0>>),
      do: {:error, %Error{kind: :null_character, actual: location(path)}},
      else: :ok
  end

  defp location([]), do: "the document"
  defp location(path), do: Enum.join(path, ".")

  # PostgreSQL compares the text that was read with the document as it
  # re-encodes, so a decimal past float precision, which decoding rounds, is
  # found, and a write that lands after the read is not mistaken for it.
  defp reads_exactly(repo, text, document) do
    case query(repo, "SELECT $1::text::jsonb = $2::text::jsonb", [text, encode(document)]) do
      [[true]] -> :ok
      _other -> {:error, %Error{kind: :inexact_document}}
    end
  end

  @doc """
  The catalog-row rule the writer and the reader share: `hdb_metadata` holds
  at most one row, and its id is 1. `rows` are every row read, each with
  the id first; the result is the sole row, or `nil` when there is none.
  """
  @spec sole_row([[term()]]) :: {:ok, [term()] | nil} | {:error, Error.t()}
  def sole_row([]), do: {:ok, nil}
  def sole_row([[1 | _rest] = row]), do: {:ok, row}

  def sole_row([[id | _rest]]),
    do: {:error, %Error{kind: :unexpected_row_id, expected: 1, actual: id}}

  def sole_row(rows),
    do: {:error, %Error{kind: :multiple_rows, expected: 1, actual: length(rows)}}

  defp bootstrap(repo, %Baseline{state: :no_schema}) do
    with :ok <- create(repo, "CREATE SCHEMA hdb_catalog", &catalog_error/1),
         do: fill_schema(repo)
  end

  defp bootstrap(repo, %Baseline{state: :empty_schema}) do
    case catalog_state(repo) do
      {:ok, :empty_schema} -> fill_schema(repo)
      {:ok, _changed} -> {:error, %Error{kind: :concurrent_bootstrap}}
      {:error, error} -> {:error, error}
    end
  end

  defp bootstrap(_repo, %Baseline{}), do: :ok

  defp fill_schema(repo) do
    with :ok <- pgcrypto(repo),
         :ok <- create(repo, @initialise_sql, &catalog_error/1),
         do: create(repo, @version_sql, &catalog_error/1)
  end

  defp create(repo, sql, on_error) do
    case repo.query(sql, [], quiet(query_type: :text)) do
      {:ok, _result} -> :ok
      {:error, error} -> on_error.(error)
    end
  end

  # PostgreSQL 13 and later have `gen_random_uuid()` built in.
  defp pgcrypto(repo) do
    case query(repo, "SELECT to_regprocedure('pg_catalog.gen_random_uuid()') IS NOT NULL", []) do
      [[true]] ->
        :ok

      [[false]] ->
        create(repo, "CREATE EXTENSION IF NOT EXISTS pgcrypto SCHEMA public", &create_error/1)
    end
  end

  # Another writer created the catalog, or an object under one of its names,
  # after the checks. The next run reads what it left.
  defp catalog_error(%Postgrex.Error{postgres: %{code: code}})
       when code in [:duplicate_schema, :duplicate_table, :duplicate_function, :duplicate_object],
       do: {:error, %Error{kind: :concurrent_bootstrap}}

  defp catalog_error(%Postgrex.Error{postgres: %{code: :unique_violation} = postgres} = error) do
    if Regex.match?(@bootstrap_constraint, Map.get(postgres, :constraint) || ""),
      do: {:error, %Error{kind: :concurrent_bootstrap}},
      else: raise(error)
  end

  defp catalog_error(error), do: create_error(error)

  defp create_error(%Postgrex.Error{postgres: %{code: :insufficient_privilege}}),
    do: {:error, %Error{kind: :bootstrap_privilege}}

  defp create_error(error), do: raise(error)

  # The catalog this transaction created needs no recheck.
  defp recheck_versions(_repo, %Baseline{state: state}) when state in @bootstrap_states, do: :ok

  defp recheck_versions(repo, %Baseline{catalog_versions: expected}) do
    with {:ok, actual} <- read_versions(repo, :ready, :share) do
      case {actual, check_versions(actual)} do
        {^expected, :ok} -> :ok
        {_changed, {:error, error}} -> {:error, error}
        {changed, :ok} -> {:error, foreign_version(Enum.join(changed || [], ", "))}
      end
    end
  end

  defp recheck(repo, %Baseline{resource_version: expected, digest: digest}) do
    rows =
      repo.all(
        from(m in "hdb_metadata",
          prefix: "hdb_catalog",
          select: [m.id, m.resource_version, fragment("md5(?::text)", m.metadata)],
          lock: "FOR UPDATE"
        ),
        quiet([])
      )

    case sole_row(rows) do
      {:ok, nil} -> same_version(expected, :absent)
      {:ok, [1, actual, ^digest]} -> same_version(expected, actual)
      {:ok, [1, ^expected, _changed]} -> {:error, %Error{kind: :content_conflict}}
      {:ok, [1, actual, _digest]} -> same_version(expected, actual)
      {:error, error} -> {:error, error}
    end
  end

  defp same_version(version, version), do: :ok

  defp same_version(expected, actual),
    do: {:error, %Error{kind: :version_conflict, expected: expected, actual: actual}}

  defp store(repo, encoded, %Baseline{resource_version: :absent}, sources),
    do: store_changed(repo, encoded, :absent, sources)

  defp store(repo, encoded, %Baseline{resource_version: version}, sources) do
    if unchanged?(repo, encoded),
      do: {:ok, :unchanged, version},
      else: store_changed(repo, encoded, version, sources)
  end

  defp store_changed(repo, encoded, baseline_version, sources) do
    with {:ok, version} <- upsert(repo, encoded, baseline_version),
         :ok <- advanced(baseline_version, version) do
      notify(repo, version, sources)
      {:ok, :applied, version}
    end
  end

  # The row takes the next version, as the engine's own write does; a trigger
  # that turns the write into another change shows as another version.
  defp advanced(:absent, 1), do: :ok
  defp advanced(version, written) when written == version + 1, do: :ok

  defp advanced(version, written),
    do: {:error, %Error{kind: :not_written, expected: version, actual: written}}

  defp unchanged?(repo, encoded),
    do:
      query(
        repo,
        "SELECT metadata::jsonb = $1::text::jsonb FROM hdb_catalog.hdb_metadata WHERE id = 1",
        [encoded]
      ) == [[true]]

  defp upsert(repo, encoded, :absent) do
    case query(repo, @insert_sql, [encoded]) do
      [[version]] -> {:ok, version}
      [] -> {:error, %Error{kind: :version_conflict, expected: :absent, actual: current(repo)}}
    end
  end

  defp upsert(repo, encoded, baseline_version) do
    case query(repo, @upsert_sql, [encoded, baseline_version]) do
      [[version]] ->
        {:ok, version}

      [] ->
        {:error,
         %Error{kind: :version_conflict, expected: baseline_version, actual: current(repo)}}
    end
  end

  defp current(repo) do
    query =
      from(m in "hdb_metadata",
        prefix: "hdb_catalog",
        where: m.id == 1,
        select: m.resource_version
      )

    case repo.one(query, quiet([])) do
      nil -> :absent
      version -> version
    end
  end

  defp notify(repo, version, sources) do
    with [[true]] <-
           query(
             repo,
             "SELECT to_regclass('hdb_catalog.hdb_schema_notifications') IS NOT NULL",
             []
           ) do
      payload = %{
        "metadata" => false,
        "remote_schemas" => [],
        "sources" => sources,
        "data_connectors" => []
      }

      query(repo, @notify_sql, [encode(payload), version, Ecto.UUID.bingenerate()])
    end

    :ok
  end

  defp query(repo, sql, params), do: repo.query!(sql, params, quiet([])).rows

  @doc """
  Adds the options that keep a query, the metadata document and any secret
  it carries out of the repo's query log and its `[..., :query]` telemetry
  event. Every `hdb_catalog` read or write that carries the document uses them.
  """
  @spec quiet(keyword()) :: keyword()
  defdelegate quiet(opts), to: Source
end
