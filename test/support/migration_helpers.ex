defmodule Authzura.MigrationHelpers do
  @moduledoc false
  # Compiles and runs metadata migrations through `Ecto.Migrator` in tests,
  # and resets what they leave behind.

  import ExUnit.Assertions
  import ExUnit.Callbacks, only: [on_exit: 1]

  alias Authzura.HasuraFixture
  alias Authzura.MigrationValues

  @doc """
  A fresh catalog, with the versions in `first..(last - 1)` forgotten (none
  by default), now and again when the test ends.
  """
  @spec clean!(module(), integer(), integer()) :: :ok
  def clean!(repo, first \\ 0, last \\ 0) do
    clean = fn ->
      forget_versions!(repo, first, last)
      HasuraFixture.reset_catalog!(repo)
    end

    clean.()
    on_exit(clean)
  end

  @doc """
  The stored row every migration test starts from (`MigrationValues.stored/0`
  at resource version 1), on the catalog `clean!/3` leaves.
  """
  @spec put_stored!(module(), integer(), integer()) :: :ok
  def put_stored!(repo, first \\ 0, last \\ 0) do
    clean!(repo, first, last)
    HasuraFixture.put_metadata!(repo, MigrationValues.stored(), 1)
  end

  @doc "Asserts that an Igniter run refused: an issue matching `pattern`, and no change."
  @spec refused(Igniter.t(), Regex.t() | String.t()) :: Igniter.t()
  def refused(igniter, pattern) do
    Igniter.Test.assert_has_issue(igniter, &(&1 =~ pattern))
    Igniter.Test.assert_unchanged(igniter)
  end

  @doc """
  The migration files an Igniter run created, as `{path, content}`, in path
  order.
  """
  @spec created_migrations(Igniter.t()) :: [{Path.t(), String.t()}]
  def created_migrations(igniter) do
    for {path, source} <- igniter.rewrite.sources,
        source.from == :string,
        path =~ ~r"/migrations/[0-9]{14}_[a-z0-9_]+[.]exs$" do
      {path, Rewrite.Source.get(source, :content)}
    end
    |> Enum.sort()
  end

  @doc "Compiles the one migration `igniter` created; see `compile!/3`."
  @spec compile_created!(Igniter.t(), module() | nil) :: {integer(), module()}
  def compile_created!(igniter, repo) do
    assert [{path, content}] = created_migrations(igniter)
    compile!(repo, path, content)
  end

  @doc """
  Compiles the migration source `content` as `{version, module}`, the version
  read from the file name `path`. When the test ends the module is unloaded
  and, unless `repo` is `nil` (a database the test drops), its version is
  forgotten if the test left it migrated.
  """
  @spec compile!(module() | nil, Path.t(), String.t()) :: {integer(), module()}
  def compile!(repo, path, content) do
    version = path |> Path.basename() |> String.split("_") |> hd() |> String.to_integer()
    [{module, _binary}] = Code.compile_string(content, path)

    on_exit(fn ->
      :code.purge(module)
      :code.delete(module)
      forget_versions!(repo, version, version + 1)
    end)

    {version, module}
  end

  @doc "Runs the migration up with `Ecto.Migrator.run/4`."
  @spec up(module(), {integer(), module()}) :: :ok | [integer()]
  def up(repo, {version, _module} = migration) do
    case Ecto.Migrator.run(repo, [migration], :up, to: version, log: false) do
      [^version] -> :ok
      versions -> versions
    end
  end

  @doc "Runs the migration down with `Ecto.Migrator.down/4`."
  @spec down(module(), {integer(), module()}) :: :ok | :already_down
  def down(repo, {version, module}), do: Ecto.Migrator.down(repo, version, module, log: false)

  @doc """
  What `fun` logs at `:info` and above, from any process. The test config
  logs only warnings, so the level is lowered while `fun` runs.
  """
  @spec capture_info_log((-> term())) :: String.t()
  def capture_info_log(fun) do
    level = Logger.level()
    Logger.configure(level: :info)

    try do
      ExUnit.CaptureLog.capture_log([level: :info], fun)
    after
      Logger.configure(level: level)
    end
  end

  @doc """
  Forgets the versions in `first..(last - 1)` a migration left recorded in
  `schema_migrations`. Only a migration that cannot run down (the baseline)
  or a test that ended before running it down needs this. A `nil` repo (a
  database the test drops) forgets nothing.
  """
  @spec forget_versions!(module() | nil, integer(), integer()) :: :ok
  def forget_versions!(nil, _first, _last), do: :ok

  def forget_versions!(repo, first, last) do
    repo.query!("DELETE FROM schema_migrations WHERE version >= $1 AND version < $2", [
      first,
      last
    ])

    :ok
  end
end
