defmodule Authzura.Parity.MetadataApply do
  @moduledoc """
  Fixtures for the metadata-apply parity suite
  (`test/parity/metadata_apply_parity_test.exs`).

    * `migrate_supported!/1` creates the tables and functions that
      `test/fixtures/metadata/supported` tracks (`public.t1`, `public.t2`,
      `public.get_t1()` and `public.get_t2(t1)`), through the fixture
      migration `#{inspect(__MODULE__)}.SupportedMigration`
    * `sort_hash_sets/1` sorts the sets the engine stores in text-hash order
    * `create_fresh!/0` and `drop_fresh!/0` create and drop the fresh-engine
      database, `authzura_parity_fresh`, on the parity database's server
    * `start_fresh_hasura!/0` and `stop_fresh_hasura!/0` start and remove
      `docker-compose.yml`'s `hasura_fresh` service, which serves that
      database
  """

  alias Authzura.Parity.Guard
  alias Ecto.Adapters.Postgres
  alias Ecto.Migrator

  @fresh_database "authzura_parity_fresh"
  @fresh_service "hasura_fresh"
  @supported_version 20_261_203_000_000

  defmodule SupportedMigration do
    @moduledoc """
    The schema `test/fixtures/metadata/supported` tracks. `get_t2` takes a
    `t1` row, so it serves both as a tracked function and as `t1`'s
    computed field `t2_rows`.
    """
    use Ecto.Migration

    @doc "Creates the tables and functions."
    @spec up() :: term()
    def up do
      execute("CREATE TABLE public.t1 (id integer PRIMARY KEY)")
      execute("CREATE TABLE public.t2 (id integer PRIMARY KEY)")

      execute(
        "CREATE FUNCTION public.get_t1() RETURNS SETOF public.t1 STABLE LANGUAGE sql AS $$ SELECT * FROM public.t1 $$"
      )

      execute("""
      CREATE FUNCTION public.get_t2(t1_row public.t1) RETURNS SETOF public.t2 STABLE LANGUAGE sql
      AS $$ SELECT * FROM public.t2 WHERE t2.id = t1_row.id $$
      """)
    end

    @doc "Drops them."
    @spec down() :: term()
    def down do
      execute("DROP FUNCTION public.get_t2(public.t1)")
      execute("DROP FUNCTION public.get_t1()")
      execute("DROP TABLE public.t2")
      execute("DROP TABLE public.t1")
    end
  end

  @doc "Runs `SupportedMigration` on `repo` unless it already ran."
  @spec migrate_supported!(module()) :: :ok | :already_up
  def migrate_supported!(repo),
    do: Migrator.up(repo, @supported_version, SupportedMigration, log: false)

  @doc """
  `metadata` with every inherited role's `role_set` and every source's
  `connection_set` sorted, where present; an absent key stays absent. The
  engine stores both `HashSet`s in the hash order of their text, which
  `Authzura.Sources.Hasura.Normalize` does not compute, so a fresh write and
  the engine's copy compare equal only as sets.
  """
  @spec sort_hash_sets(map()) :: map()
  def sort_hash_sets(metadata) do
    metadata
    |> update_present("inherited_roles", fn roles ->
      Enum.map(roles, &sort_key(&1, "role_set"))
    end)
    |> update_present("sources", fn sources -> Enum.map(sources, &sort_connection_set/1) end)
  end

  defp sort_connection_set(source),
    do: update_present(source, "configuration", &sort_key(&1, "connection_set"))

  defp sort_key(map, key), do: update_present(map, key, &sort_list/1)

  defp sort_list(list) when is_list(list), do: Enum.sort(list)
  defp sort_list(other), do: other

  # Updates `key` only where it is present, so an absent key stays absent.
  defp update_present(map, key, fun) when is_map_key(map, key), do: Map.update!(map, key, fun)
  defp update_present(map, _key, _fun), do: map

  @doc """
  The fresh-engine database's URL: `AUTHZURA_PARITY_DB_URL` with the
  database `authzura_parity_fresh`. The parity URL passes
  `Authzura.Parity.Guard.check!/2` first, so the fresh database lives on the
  parity server.
  """
  @spec fresh_url() :: String.t()
  def fresh_url,
    do: Guard.db_url() |> URI.parse() |> Map.put(:path, "/" <> @fresh_database) |> URI.to_string()

  defp fresh_config, do: Ecto.Repo.Supervisor.parse_url(fresh_url())

  @doc "Creates `authzura_parity_fresh`, dropping a copy a crashed run left behind."
  @spec create_fresh!() :: :ok
  def create_fresh! do
    case Postgres.storage_up(fresh_config()) do
      :ok ->
        :ok

      {:error, :already_up} ->
        :ok = drop_fresh!()
        :ok = Postgres.storage_up(fresh_config())
    end
  end

  @doc "Drops `authzura_parity_fresh` when it exists."
  @spec drop_fresh!() :: :ok
  def drop_fresh! do
    case Postgres.storage_down([force_drop: true] ++ fresh_config()) do
      :ok -> :ok
      {:error, :already_down} -> :ok
    end
  end

  @doc """
  Starts `hasura_fresh` and waits for its health check. `--no-deps` leaves
  the running `postgres` service as it is.
  """
  @spec start_fresh_hasura!() :: :ok
  def start_fresh_hasura!,
    do: compose!(["up", "-d", "--wait", "--no-deps", "--force-recreate", @fresh_service])

  @doc "Stops and removes `hasura_fresh`."
  @spec stop_fresh_hasura!() :: :ok
  def stop_fresh_hasura!, do: compose!(["rm", "--stop", "--force", @fresh_service])

  defp compose!(args) do
    case System.cmd("docker", ["compose" | args], stderr_to_stdout: true) do
      {_output, 0} ->
        :ok

      {output, status} ->
        raise "docker compose #{Enum.join(args, " ")} exited #{status}: #{output}"
    end
  end
end
