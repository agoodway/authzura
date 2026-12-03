defmodule Mix.Tasks.Authzura.Metadata.Apply do
  @shortdoc "Writes a Hasura metadata directory into hdb_catalog.hdb_metadata"

  @moduledoc """
  Writes a Hasura v2 metadata directory into `hdb_catalog.hdb_metadata`
  without a Hasura server.

      mix authzura.metadata.apply --repo MyApp.Repo --dir hasura/metadata [--metadata-repo R] [--source NAME] [--dry-run] [--strict] [--skip-actions] [--allow-denied] [--allow-unvalidated-sources]

  The task starts the repo (and the metadata repo, when given) and runs
  `Authzura.Sources.Hasura.Apply.run/2`, which reads the directory, validates
  it against the data repo, and stores it. It needs `{:yaml_elixir, "~> 2.12"}`
  in the host project's deps.

  It refuses when `config :authzura, metadata: :migrations` is set, before
  reading the directory: migration-made metadata is never overwritten from
  YAML.

  The last line printed states the outcome (see
  `Authzura.Sources.Hasura.Apply`); a `refused:` or `failed:` line goes to
  stderr, every other line to stdout. The task exits 1 when the run is
  refused or fails, and 0 otherwise.

  ## Options

    * `--repo` (required) - the data repo, the one holding the tables
    * `--dir` (required) - the Hasura metadata directory
    * `--metadata-repo` - the repo holding `hdb_catalog.hdb_metadata`
      (default: `--repo`)
    * `--source` - the Hasura source name (default: the configured
      `config :authzura, metadata_source:`, else `default`)
    * `--dry-run` - print what would change and write nothing (it compares
      the directory with the stored row, takes no lock and creates no
      catalog)
    * `--strict` - refuse when validation reports warnings
    * `--skip-actions` - ignore the directory's actions and keep the stored
      `actions` and `custom_types`
    * `--allow-denied` - write even when validation reports denies
    * `--allow-unvalidated-sources` - write even when sources other than
      `--source` hold tables or functions, which validation does not cover
  """

  use Mix.Task

  alias Authzura.MixTask
  alias Authzura.Sources.Hasura.{Apply, MigrationRunner}
  alias Authzura.Sources.Hasura.Apply.Result

  @switches [
    repo: :string,
    dir: :string,
    metadata_repo: :string,
    source: :string,
    dry_run: :boolean,
    strict: :boolean,
    skip_actions: :boolean,
    allow_denied: :boolean,
    allow_unvalidated_sources: :boolean
  ]
  @usage "usage: mix authzura.metadata.apply --repo MyApp.Repo --dir DIR [--metadata-repo R] [--source NAME] [--dry-run] [--strict] [--skip-actions] [--allow-denied] [--allow-unvalidated-sources]"

  @doc "Applies the directory; see the moduledoc."
  @impl Mix.Task
  @spec run([String.t()]) :: :ok
  def run(args) do
    {opts, %{}} = MixTask.parse!(args, @switches, [], @usage, [:dir])

    {repo, metadata_repo} =
      MixTask.boot!(Keyword.get(opts, :repo), Keyword.get(opts, :metadata_repo), @usage)

    opts
    |> Keyword.fetch!(:dir)
    |> Apply.run(
      [
        repo: metadata_repo,
        data_repo: repo,
        source_name: Keyword.get_lazy(opts, :source, &MigrationRunner.source_name/0),
        metadata: Application.get_env(:authzura, :metadata)
      ] ++
        Keyword.take(opts, [
          :dry_run,
          :strict,
          :skip_actions,
          :allow_denied,
          :allow_unvalidated_sources
        ]) ++
        [output: &MixTask.print/1]
    )
    |> finish()
  end

  defp finish(%Result{} = result) do
    case Result.exit_code(result) do
      0 -> :ok
      code -> exit({:shutdown, code})
    end
  end
end
