defmodule Mix.Tasks.Authzura.Metadata.Apply do
  @shortdoc "Writes a Hasura metadata directory into hdb_catalog.hdb_metadata"

  @moduledoc """
  Writes a Hasura v2 metadata directory into `hdb_catalog.hdb_metadata`
  without a Hasura server.

      mix authzura.metadata.apply --repo MyApp.Repo --dir hasura/metadata [--metadata-repo R] [--source default] [--dry-run] [--strict] [--skip-actions] [--allow-denied] [--allow-unvalidated-sources]

  The task starts the repo (and the metadata repo, when given) and runs
  `Authzura.Sources.Hasura.Apply.run/2`, which reads the directory, validates
  it against the data repo, and stores it. It needs `{:yaml_elixir, "~> 2.12"}`
  in the host project's deps.

  The last line printed states the outcome (see
  `Authzura.Sources.Hasura.Apply`); a `refused:` or `failed:` line goes to
  stderr, every other line to stdout. The task exits 1 when the run is
  refused or fails, and 0 otherwise.

  ## Options

    * `--repo` (required) - the data repo, the one holding the tables
    * `--dir` (required) - the Hasura metadata directory
    * `--metadata-repo` - the repo holding `hdb_catalog.hdb_metadata`
      (default: `--repo`)
    * `--source` - the Hasura source name (default `default`)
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
  alias Authzura.Sources.Hasura.Apply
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
  @usage "usage: mix authzura.metadata.apply --repo MyApp.Repo --dir DIR [--metadata-repo R] [--source default] [--dry-run] [--strict] [--skip-actions] [--allow-denied] [--allow-unvalidated-sources]"

  @doc "Applies the directory; see the moduledoc."
  @impl Mix.Task
  @spec run([String.t()]) :: :ok
  def run(args) do
    opts = parse(args)
    dir = Keyword.get(opts, :dir) || Mix.raise("--dir is required. #{@usage}")

    # Compiles and configures the host app, so its repo modules can be found.
    Mix.Task.run("app.config")

    repo = opts |> Keyword.get(:repo) |> MixTask.repo!(@usage)
    metadata_repo = opts |> Keyword.get(:metadata_repo) |> MixTask.metadata_repo(repo, @usage)
    MixTask.start([repo, metadata_repo])

    dir
    |> Apply.run(
      [
        repo: metadata_repo,
        data_repo: repo,
        source_name: Keyword.get(opts, :source, "default")
      ] ++
        Keyword.take(opts, [
          :dry_run,
          :strict,
          :skip_actions,
          :allow_denied,
          :allow_unvalidated_sources
        ]) ++
        [output: &print/1]
    )
    |> finish()
  end

  # Refusal and failure lines go to stderr; every other line to stdout.
  defp print("refused: " <> _rest = line), do: Mix.shell().error(line)
  defp print("failed: " <> _rest = line), do: Mix.shell().error(line)
  defp print(line), do: Mix.shell().info(line)

  defp parse(args) do
    case OptionParser.parse(args, strict: @switches) do
      {opts, [], []} -> opts
      _invalid -> Mix.raise("invalid arguments. #{@usage}")
    end
  end

  defp finish(%Result{} = result) do
    case Result.exit_code(result) do
      0 -> :ok
      code -> exit({:shutdown, code})
    end
  end
end
