defmodule Authzura.Sources.Hasura.Catalog do
  @moduledoc false
  # Reads and writes `hdb_catalog.hdb_metadata` the way the Hasura engine
  # does, without a Hasura server.
  #
  # `baseline/1` reads the current state. `write/4` then stores a document in
  # one transaction: it creates the catalog when the schema is missing,
  # rechecks the catalog version and the baseline under locks, upserts the
  # row with the engine's optimistic version check, and notifies a running
  # engine through `hdb_schema_notifications`. A dry run takes no lock and
  # writes nothing.

  alias Authzura.Sources.Hasura.Catalog.{Baseline, Error}
  alias Ecto.Adapters.SQL

  @catalog_version "48"
  @lock_timeout "5s"
  @initialise_path Path.join([__DIR__, "catalog", "initialise.sql"])
  @external_resource @initialise_path
  @initialise_sql File.read!(@initialise_path)

  # Unique violations a concurrent bootstrap raises: the schema itself, a
  # catalog table's type or relation name, or the catalog's own indexes.
  @bootstrap_constraint ~r/^(pg_namespace_|pg_type_typname_nsp|pg_class_relname_nsp|hdb_)/

  @upsert_sql """
  INSERT INTO hdb_catalog.hdb_metadata (id, metadata) VALUES (1, $1::json)
  ON CONFLICT (id) DO UPDATE SET metadata = $1::json,
    resource_version = hdb_catalog.hdb_metadata.resource_version + 1
    WHERE hdb_catalog.hdb_metadata.resource_version = $2
  RETURNING resource_version
  """

  @insert_sql """
  INSERT INTO hdb_catalog.hdb_metadata (id, metadata) VALUES (1, $1::json)
  ON CONFLICT (id) DO NOTHING
  RETURNING resource_version
  """

  @notify_sql """
  INSERT INTO hdb_catalog.hdb_schema_notifications
    (id, notification, resource_version, instance_id, updated_at)
  VALUES (1, $1::json, $2, $3::text::uuid, now())
  ON CONFLICT (id) DO UPDATE SET notification = EXCLUDED.notification,
    resource_version = EXCLUDED.resource_version,
    instance_id = EXCLUDED.instance_id,
    updated_at = EXCLUDED.updated_at
  """

  @doc "The `hdb_version` the writer creates and accepts."
  @spec version() :: String.t()
  def version, do: @catalog_version

  @doc """
  Reads the catalog state, as the engine does (all rows).

  Returns an error for a partial catalog, a catalog at a foreign
  `hdb_version`, more than one `hdb_metadata` row, or a sole row whose id is
  not 1. A catalog with `hdb_metadata` but no `hdb_version` is accepted.
  """
  @spec baseline(module()) :: {:ok, Baseline.t()} | {:error, Error.t()}
  def baseline(repo) do
    with {:ok, state} <- catalog_state(repo),
         {:ok, versions} <- read_versions(repo, state, ""),
         :ok <- check_versions(versions) do
      read_rows(repo, state, versions)
    end
  end

  @doc """
  Writes `document` against `baseline`.

  Options:

    * `:dry_run` - compare `document` with the stored row, without a lock or
      a write, and return `:would_apply` or `:unchanged`
    * `:sources` - source names for the notification payload (default `[]`)
    * `:lock_timeout` - the write transaction's `lock_timeout` (default `"5s"`)
    * `:before_write` - a function called just before the write transaction

  Returns the outcome and the resource version stored (or, for a dry run
  that would apply, the version a write would store).
  """
  @spec write(module(), map(), Baseline.t(), keyword()) ::
          {:ok, :unchanged | :applied | :would_apply, pos_integer()}
          | {:error, Error.t()}
  def write(repo, document, %Baseline{} = baseline, opts \\ []) do
    if Keyword.get(opts, :dry_run, false),
      do: dry_run(repo, document, baseline),
      else: write_transaction(repo, document, baseline, opts)
  end

  defp dry_run(_repo, _document, %Baseline{resource_version: :absent}),
    do: {:ok, :would_apply, 1}

  defp dry_run(repo, document, %Baseline{resource_version: version}) do
    if unchanged?(repo, document),
      do: {:ok, :unchanged, version},
      else: {:ok, :would_apply, version + 1}
  end

  defp write_transaction(repo, document, baseline, opts) do
    sources = Keyword.get(opts, :sources, [])
    lock_timeout = Keyword.get(opts, :lock_timeout, @lock_timeout)
    if before_write = Keyword.get(opts, :before_write), do: before_write.()

    result =
      repo.transaction(fn ->
        query(repo, "SELECT set_config('lock_timeout', $1, true)", [lock_timeout])
        write_locked(repo, document, baseline, sources)
      end)

    case result do
      {:ok, {outcome, version}} -> {:ok, outcome, version}
      {:error, %Error{} = error} -> {:error, error}
    end
  end

  # The body of `write/4`'s transaction: an error rolls back.
  defp write_locked(repo, document, baseline, sources) do
    with :ok <- bootstrap(repo, baseline),
         :ok <- recheck_versions(repo, baseline),
         :ok <- recheck(repo, baseline),
         {:ok, outcome, version} <- store(repo, document, baseline, sources) do
      {outcome, version}
    else
      {:error, %Error{} = error} -> repo.rollback(error)
    end
  rescue
    error in Postgrex.Error -> rollback_locked(repo, error, __STACKTRACE__)
  end

  # `lock_timeout` expired waiting for another writer's lock.
  defp rollback_locked(repo, %Postgrex.Error{postgres: %{code: :lock_not_available}}, _trace),
    do: repo.rollback(%Error{kind: :locked})

  defp rollback_locked(_repo, error, trace), do: reraise(error, trace)

  defp catalog_state(repo) do
    case query(repo, "SELECT to_regnamespace('hdb_catalog') IS NOT NULL", []) do
      [[false]] -> {:ok, :no_schema}
      [[true]] -> ready_state(repo)
    end
  end

  defp ready_state(repo) do
    case query(repo, "SELECT to_regclass('hdb_catalog.hdb_metadata') IS NOT NULL", []) do
      [[true]] -> {:ok, :ready}
      [[false]] -> {:error, %Error{kind: :partial_catalog}}
    end
  end

  # The sorted `hdb_version` rows, or `nil` when there is no such table.
  defp read_versions(_repo, :no_schema, _lock), do: {:ok, nil}

  defp read_versions(repo, :ready, lock) do
    case query(repo, "SELECT to_regclass('hdb_catalog.hdb_version') IS NOT NULL", []) do
      [[false]] ->
        {:ok, nil}

      [[true]] ->
        versions =
          repo
          |> query("SELECT version FROM hdb_catalog.hdb_version" <> lock, [])
          |> List.flatten()
          |> Enum.sort()

        {:ok, versions}
    end
  end

  defp check_versions(nil), do: :ok

  defp check_versions(versions) do
    case Enum.reject(versions, &(&1 == @catalog_version)) do
      [] -> :ok
      [found | _] -> {:error, foreign_version(found)}
    end
  end

  defp foreign_version(found),
    do: %Error{kind: :foreign_catalog_version, expected: @catalog_version, actual: found}

  defp read_rows(_repo, :no_schema, versions),
    do:
      {:ok,
       %Baseline{
         state: :no_schema,
         document: nil,
         resource_version: :absent,
         catalog_versions: versions
       }}

  defp read_rows(repo, :ready, versions) do
    rows =
      query(
        repo,
        "SELECT id, metadata::jsonb, resource_version FROM hdb_catalog.hdb_metadata",
        []
      )

    with {:ok, row} <- sole_row(rows) do
      {document, version} = row_fields(row)

      {:ok,
       %Baseline{
         state: :ready,
         document: document,
         resource_version: version,
         catalog_versions: versions
       }}
    end
  end

  defp row_fields(nil), do: {nil, :absent}
  defp row_fields([_id, document, version]), do: {document, version}

  # `hdb_metadata` holds at most one row, and its id is 1.
  defp sole_row([]), do: {:ok, nil}
  defp sole_row([[1 | _rest] = row]), do: {:ok, row}

  defp sole_row([[id | _rest]]),
    do: {:error, %Error{kind: :unexpected_row_id, expected: 1, actual: id}}

  defp sole_row(rows),
    do: {:error, %Error{kind: :multiple_rows, expected: 1, actual: length(rows)}}

  defp bootstrap(repo, %Baseline{state: :no_schema}) do
    repo
    |> bootstrap_statements()
    |> Enum.reduce_while(:ok, fn sql, :ok ->
      case SQL.query(repo, sql, [], quiet(query_type: :text)) do
        {:ok, _result} -> {:cont, :ok}
        {:error, error} -> {:halt, bootstrap_error(error)}
      end
    end)
  end

  defp bootstrap(_repo, %Baseline{}), do: :ok

  defp bootstrap_statements(repo) do
    ["CREATE SCHEMA hdb_catalog"] ++
      pgcrypto(repo) ++
      [
        @initialise_sql,
        "INSERT INTO hdb_catalog.hdb_version (version, upgraded_on) VALUES ('#{@catalog_version}', now())"
      ]
  end

  # PostgreSQL 13 and later have `gen_random_uuid()` built in.
  defp pgcrypto(repo) do
    case query(repo, "SELECT to_regprocedure('pg_catalog.gen_random_uuid()') IS NOT NULL", []) do
      [[true]] -> []
      [[false]] -> ["CREATE EXTENSION IF NOT EXISTS pgcrypto SCHEMA public"]
    end
  end

  # A concurrent bootstrap created the catalog between baseline and write.
  defp bootstrap_error(%Postgrex.Error{postgres: %{code: code}})
       when code in [:duplicate_schema, :duplicate_table],
       do: {:error, %Error{kind: :concurrent_bootstrap}}

  defp bootstrap_error(%Postgrex.Error{postgres: %{code: :unique_violation} = postgres} = error) do
    if Regex.match?(@bootstrap_constraint, Map.get(postgres, :constraint) || ""),
      do: {:error, %Error{kind: :concurrent_bootstrap}},
      else: raise(error)
  end

  defp bootstrap_error(%Postgrex.Error{postgres: %{code: :insufficient_privilege}}),
    do: {:error, %Error{kind: :bootstrap_privilege}}

  defp bootstrap_error(error), do: raise(error)

  # The catalog this transaction created needs no recheck.
  defp recheck_versions(_repo, %Baseline{state: :no_schema}), do: :ok

  defp recheck_versions(repo, %Baseline{catalog_versions: expected}) do
    {:ok, actual} = read_versions(repo, :ready, " FOR SHARE")

    case {actual, check_versions(actual)} do
      {^expected, :ok} -> :ok
      {_changed, {:error, error}} -> {:error, error}
      {changed, :ok} -> {:error, foreign_version(Enum.join(changed || [], ", "))}
    end
  end

  defp recheck(repo, %Baseline{resource_version: expected}) do
    rows = query(repo, "SELECT id, resource_version FROM hdb_catalog.hdb_metadata FOR UPDATE", [])

    case sole_row(rows) do
      {:ok, nil} -> same_version(expected, :absent)
      {:ok, [1, actual]} -> same_version(expected, actual)
      {:error, error} -> {:error, error}
    end
  end

  defp same_version(version, version), do: :ok

  defp same_version(expected, actual),
    do: {:error, %Error{kind: :version_conflict, expected: expected, actual: actual}}

  defp store(repo, document, %Baseline{resource_version: :absent}, sources),
    do: store_changed(repo, document, :absent, sources)

  defp store(repo, document, %Baseline{resource_version: version}, sources) do
    if unchanged?(repo, document),
      do: {:ok, :unchanged, version},
      else: store_changed(repo, document, version, sources)
  end

  defp store_changed(repo, document, baseline_version, sources) do
    with {:ok, version} <- upsert(repo, document, baseline_version) do
      notify(repo, version, sources)
      {:ok, :applied, version}
    end
  end

  defp unchanged?(repo, document),
    do:
      query(
        repo,
        "SELECT metadata::jsonb = $1::jsonb FROM hdb_catalog.hdb_metadata WHERE id = 1",
        [document]
      ) == [[true]]

  defp upsert(repo, document, :absent) do
    case query(repo, @insert_sql, [document]) do
      [[version]] -> {:ok, version}
      [] -> {:error, %Error{kind: :version_conflict, expected: :absent, actual: current(repo)}}
    end
  end

  defp upsert(repo, document, baseline_version) do
    case query(repo, @upsert_sql, [document, baseline_version]) do
      [[version]] ->
        {:ok, version}

      [] ->
        {:error,
         %Error{kind: :version_conflict, expected: baseline_version, actual: current(repo)}}
    end
  end

  defp current(repo) do
    case query(repo, "SELECT resource_version FROM hdb_catalog.hdb_metadata WHERE id = 1", []) do
      [[version]] -> version
      [] -> :absent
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

      query(repo, @notify_sql, [payload, version, Ecto.UUID.generate()])
    end

    :ok
  end

  defp query(repo, sql, params), do: SQL.query!(repo, sql, params, quiet([])).rows

  # Keeps the metadata document, and any secret it carries, out of the
  # repo's query log and its `[..., :query]` telemetry event.
  defp quiet(opts), do: [log: false, telemetry_event: nil] ++ opts
end
