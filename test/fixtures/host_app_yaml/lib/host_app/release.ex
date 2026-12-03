defmodule HostApp.Release do
  @moduledoc """
  Release tasks, run with `bin/host eval "HostApp.Release.apply_metadata()"`.

  The Applying metadata guide's release example: `apply_metadata/0` writes the Hasura
  metadata directory shipped in `priv/metadata` into
  `hdb_catalog.hdb_metadata` through `Host.MetadataRepo`, validating it
  against `Host.Repo`, with no Mix and no Hasura server.
  """

  alias Authzura.Sources.Hasura.Apply
  alias Authzura.Sources.Hasura.Apply.Result

  @app :host
  @not_started "failed: could not start the repos; check their connection settings"

  @doc """
  Starts both repos, applies `priv/metadata` through
  `Authzura.Sources.Hasura.Apply.run/2`, and halts with status 1 when a repo
  cannot start or the run is refused or fails.
  """
  @spec apply_metadata() :: :ok
  def apply_metadata do
    Application.load(@app)
    dir = Application.app_dir(@app, "priv/metadata")

    result =
      Ecto.Migrator.with_repo(Host.MetadataRepo, fn metadata_repo ->
        Ecto.Migrator.with_repo(Host.Repo, fn repo ->
          Apply.run(dir, repo: metadata_repo, data_repo: repo, output: &IO.puts/1)
        end)
      end)

    case result do
      {:ok, {:ok, %Result{} = result, _apps}, _metadata_apps} -> halt_on_failure(result)
      {:ok, {:error, _reason}, _metadata_apps} -> fail(@not_started)
      {:error, _reason} -> fail(@not_started)
    end
  end

  defp halt_on_failure(result) do
    case Result.exit_code(result) do
      0 -> :ok
      code -> System.halt(code)
    end
  end

  defp fail(message) do
    IO.puts(:stderr, message)
    System.halt(1)
  end
end
