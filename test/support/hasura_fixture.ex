defmodule Authzura.HasuraFixture do
  @moduledoc """
  Builds Hasura v2 (format v3) metadata documents for tests.

  Table entries are written as Elixir maps with atom or string keys; every
  key is stringified, and every `{schema, name}` tuple becomes Hasura's
  `%{"schema" => schema, "name" => name}` table object. Everything else is
  passed through, so entries read like the JSON Hasura stores.

      HasuraFixture.metadata([
        %{
          table: {"public", "articles"},
          select_permissions: [%{role: "user", permission: %{columns: "*", filter: %{}}}]
        }
      ])

  For sandboxed tests, `snapshot!/2` builds the snapshot the Hasura source
  would load, in the test process (no transaction), and `start_instance!/4`
  serves it from an instance backed by `Authzura.TestSource`, so the Store
  validates it but never touches the database.
  """

  import ExUnit.Callbacks, only: [on_exit: 1, start_supervised!: 1]

  alias Authzura.Adapters.Postgres
  alias Authzura.Model.Snapshot
  alias Authzura.{Session, TestSource}
  alias Authzura.Sources.Hasura
  alias Authzura.Sources.Hasura.Metadata

  @doc """
  Returns a metadata map with one source holding `tables`.

  Options:

    * `:source` - the source name (default `"default"`)
    * `:inherited_roles` - top-level `inherited_roles` entries
    * `:functions` - the built source's `functions` entries
    * `:sources` - extra source maps appended after the built one
  """
  @spec metadata([map()], keyword()) :: map()
  def metadata(tables, opts \\ []) when is_list(tables) and is_list(opts) do
    source = %{
      "name" => Keyword.get(opts, :source, "default"),
      "kind" => "postgres",
      "tables" => Enum.map(tables, &json/1),
      "configuration" => %{"connection_info" => %{"database_url" => %{"from_env" => "PG_URL"}}}
    }

    source = put_functions(source, Keyword.get(opts, :functions))

    %{"version" => 3, "sources" => [source | Enum.map(Keyword.get(opts, :sources, []), &json/1)]}
    |> put_inherited(Keyword.get(opts, :inherited_roles))
  end

  @doc """
  A `select_permissions` entry list granting `role` the `columns` (or `"*"`)
  under `filter` (default: all rows).
  """
  @spec select_permissions(String.t(), [String.t()] | String.t(), map()) :: [map()]
  def select_permissions(role, columns, filter \\ %{}),
    do: [%{role: role, permission: %{columns: columns, filter: filter}}]

  @doc "A `functions` entry granting execute on `function` (a name or `{schema, name}`) to `roles`."
  @spec function_grants(String.t() | {String.t(), String.t()}, [String.t()]) :: map()
  def function_grants(function, roles),
    do: %{function: function, permissions: Enum.map(roles, &%{role: &1})}

  @doc "A manual object relationship entry."
  @spec object_relationship(String.t(), {String.t(), String.t()}, map()) :: map()
  def object_relationship(name, remote_table, column_mapping),
    do: manual_relationship(name, remote_table, column_mapping)

  @doc "A manual array relationship entry."
  @spec array_relationship(String.t(), {String.t(), String.t()}, map()) :: map()
  def array_relationship(name, remote_table, column_mapping),
    do: manual_relationship(name, remote_table, column_mapping)

  @doc "A relationship inferred from a local or remote foreign key."
  @spec fk_relationship(String.t(), String.t() | [String.t()] | map()) :: map()
  def fk_relationship(name, constraint),
    do: %{name: name, using: %{foreign_key_constraint_on: constraint}}

  defp manual_relationship(name, remote_table, column_mapping),
    do: %{
      name: name,
      using: %{
        manual_configuration: %{remote_table: remote_table, column_mapping: column_mapping}
      }
    }

  @doc """
  Replaces the single `hdb_catalog.hdb_metadata` row with `metadata` at
  `resource_version`, writing the row directly (no version check, no
  notification). Test fixture only.
  """
  @spec put_metadata!(module(), map(), integer()) :: :ok
  def put_metadata!(repo, metadata, resource_version \\ 1) when is_map(metadata) do
    repo.query!("DELETE FROM hdb_catalog.hdb_metadata")

    repo.query!(
      "INSERT INTO hdb_catalog.hdb_metadata (id, metadata, resource_version) VALUES (1, $1, $2)",
      [metadata, resource_version]
    )

    :ok
  end

  @doc "Drops the `hdb_catalog` schema and everything in it."
  @spec drop_catalog!(module()) :: :ok
  def drop_catalog!(repo) do
    repo.query!("DROP SCHEMA IF EXISTS hdb_catalog CASCADE")
    :ok
  end

  @doc "Replaces `hdb_catalog` with a schema that holds nothing."
  @spec empty_catalog!(module()) :: :ok
  def empty_catalog!(repo) do
    drop_catalog!(repo)
    repo.query!("CREATE SCHEMA hdb_catalog")
    :ok
  end

  @doc """
  Replaces `hdb_catalog` with the stand-in the test migration builds: only an
  empty `hdb_metadata` table.
  """
  @spec reset_catalog!(module()) :: :ok
  def reset_catalog!(repo) do
    empty_catalog!(repo)

    repo.query!("""
    CREATE TABLE hdb_catalog.hdb_metadata (
      id integer PRIMARY KEY,
      metadata json NOT NULL,
      resource_version integer NOT NULL DEFAULT 1
    )
    """)

    :ok
  end

  @doc "`reset_catalog!/1` now and again when the test exits."
  @spec isolate_catalog!(module()) :: :ok
  def isolate_catalog!(repo) do
    on_exit(fn -> reset_catalog!(repo) end)
    reset_catalog!(repo)
  end

  @doc """
  What `hdb_catalog` holds, as sorted `[kind, name, body]` rows: its
  relations, types and functions (the only kind with a body), except the
  indexes and types PostgreSQL makes for a constraint or a table.
  """
  @spec catalog_objects!(module()) :: [[String.t() | nil]]
  def catalog_objects!(repo) do
    rows!(repo, """
    SELECT 'relation', c.relname::text, NULL FROM pg_class c
    WHERE c.relnamespace = to_regnamespace('hdb_catalog')
      AND NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conindid = c.oid AND contype <> 'f')
    UNION ALL
    SELECT 'type', t.typname::text, NULL FROM pg_type t
    WHERE t.typnamespace = to_regnamespace('hdb_catalog') AND t.typrelid = 0 AND t.typelem = 0
    UNION ALL
    SELECT 'function', p.proname::text, p.prosrc FROM pg_proc p
    WHERE p.pronamespace = to_regnamespace('hdb_catalog')
    ORDER BY 1, 2
    """)
  end

  @doc "A statement creating a host's own `hdb_catalog.gen_hasura_uuid` with `arguments`."
  @spec host_function(String.t()) :: String.t()
  def host_function(arguments \\ ""),
    do:
      "CREATE FUNCTION hdb_catalog.gen_hasura_uuid(#{arguments}) RETURNS uuid " <>
        "LANGUAGE sql AS 'SELECT NULL::uuid'"

  @doc "Runs `sql` with `params` and returns the result rows."
  @spec rows!(module(), String.t(), list()) :: [list()]
  def rows!(repo, sql, params \\ []), do: repo.query!(sql, params).rows

  @doc """
  The stored `hdb_catalog.hdb_metadata` row of `repo`, decoded, with its
  `resource_version`. Raises unless exactly one row is stored.
  """
  @spec stored!(module()) :: {map(), integer()}
  def stored!(repo) do
    [[document, version]] =
      rows!(repo, "SELECT metadata::jsonb, resource_version FROM hdb_catalog.hdb_metadata")

    {document, version}
  end

  @doc "Writes `content` to `path` under `dir`, creating its folders, and returns the whole path."
  @spec put_file!(Path.t(), Path.t(), iodata()) :: Path.t()
  def put_file!(dir, path, content) do
    path = Path.join(dir, path)
    File.mkdir_p!(Path.dirname(path))
    File.write!(path, content)
    path
  end

  @doc """
  Writes `metadata` (a format v3 document, as `metadata/2` builds) to `dir`
  as a Hasura metadata directory and returns `dir`: `version.yaml`,
  `databases/databases.yaml` and, when present, `inherited_roles.yaml`. JSON
  is YAML, so each file holds the JSON encoding.
  """
  @spec write_project!(Path.t(), map()) :: Path.t()
  def write_project!(dir, %{"version" => version, "sources" => sources} = metadata) do
    File.mkdir_p!(Path.join(dir, "databases"))
    File.write!(Path.join(dir, "version.yaml"), "version: #{version}\n")
    File.write!(Path.join([dir, "databases", "databases.yaml"]), Jason.encode!(sources))

    with %{"inherited_roles" => roles} <- metadata,
         do: File.write!(Path.join(dir, "inherited_roles.yaml"), Jason.encode!(roles))

    dir
  end

  @doc """
  Introspects `metadata`'s `"default"` source and assembles the snapshot with
  the same builder `Authzura.Sources.Hasura.load/1` uses, but in the calling
  process and outside any transaction, so it works inside the SQL sandbox.
  Like the source's, the snapshot is unvalidated: the Store validates it.
  """
  @spec snapshot!(module(), map()) :: Snapshot.t()
  def snapshot!(repo, metadata) when is_map(metadata) do
    {:ok, refs} = Metadata.tracked_tables(metadata, "default")
    {:ok, tables, fks} = Postgres.introspect(repo, refs)
    Hasura.build_snapshot(metadata, "default", tables, fks, Postgres, "fixture")
  end

  @doc """
  Starts an instance named `name` serving `snapshot!(repo, metadata)` and
  returns `name` once its first generation is published. `opts` are extra
  instance options, such as `admin_role:`.
  """
  @spec start_instance!(atom(), module(), map(), keyword()) :: atom()
  def start_instance!(name, repo, metadata, opts \\ []) do
    {name, _agent} = start_instance_with_source!(name, repo, metadata, opts)
    name
  end

  @doc """
  Like `start_instance!/4`, but also returns the `Authzura.TestSource`
  agent, so a test can serve another snapshot later:
  `TestSource.put(agent, snapshot: snapshot!(repo, m), version: v)` then
  `Authzura.reload(name)`.
  """
  @spec start_instance_with_source!(atom(), module(), map(), keyword()) :: {atom(), pid()}
  def start_instance_with_source!(name, repo, metadata, opts \\ []) do
    agent =
      start_supervised!(
        Supervisor.child_spec(
          {TestSource, snapshot: snapshot!(repo, metadata), version: "fixture"},
          id: {TestSource, name}
        )
      )

    source = {TestSource, agent: agent}

    start_supervised!(
      {Authzura,
       Keyword.merge(
         [name: name, repo: repo, source: source, poll_interval: nil, max_staleness: :infinity],
         opts
       )}
    )

    :ok = Authzura.reload(name)
    {name, agent}
  end

  @doc "A session for `role` carrying the `x-hasura-*` `vars`."
  @spec session!(String.t(), map()) :: Session.t()
  def session!(role, vars \\ %{}) when is_binary(role) and is_map(vars) do
    {:ok, session} = Session.new(Map.put(vars, "x-hasura-role", role), [])
    session
  end

  @doc "Reads and decodes the JSON file at `path`."
  @spec read_json!(Path.t()) :: term()
  def read_json!(path), do: path |> File.read!() |> Jason.decode!()

  defp put_functions(source, nil), do: source
  defp put_functions(source, functions), do: Map.put(source, "functions", json(functions))

  defp put_inherited(metadata, nil), do: metadata
  defp put_inherited(metadata, roles), do: Map.put(metadata, "inherited_roles", json(roles))

  @doc """
  An entry as the builders write it: every key stringified and every
  `{schema, name}` tuple a table object.
  """
  @spec json(term()) :: term()
  def json({schema, name}) when is_binary(schema) and is_binary(name),
    do: %{"schema" => schema, "name" => name}

  def json(map) when is_map(map),
    do: Map.new(map, fn {key, value} -> {key(key), json(value)} end)

  def json(list) when is_list(list), do: Enum.map(list, &json/1)
  def json(value), do: value

  defp key(key) when is_atom(key), do: Atom.to_string(key)
  defp key(key) when is_binary(key), do: key
end
