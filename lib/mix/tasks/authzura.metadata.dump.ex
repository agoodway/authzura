defmodule Mix.Tasks.Authzura.Metadata.Dump do
  @shortdoc "Writes the stored Hasura metadata to readable JSON files"

  @moduledoc """
  Writes the metadata stored in `hdb_catalog.hdb_metadata` to JSON files, one
  per table and function, for people to read and review.

      mix authzura.metadata.dump --repo MyApp.Repo --dir DIR [--check] [--source NAME]

  The task starts the repo and runs `Authzura.Sources.Hasura.Dump.write/3`, or
  `Authzura.Sources.Hasura.Dump.check/3` with `--check`. It only reads the
  database.

  It writes `source.json`, `tables/<schema>.<table>.json` and
  `functions/<schema>.<function>.json` under `--dir`. Writing owns the
  `tables/` and `functions/` folders there: any other `.json` file, or
  symbolic link with such a name, directly inside them is deleted, and so is a
  `.authzura-tmp` file an interrupted run left there or in `--dir`
  (`.source.json.authzura-tmp`). No other file is touched. It refuses to write
  when `source.json` names another source, or when there is no `source.json`
  and `tables/` or `functions/` holds a `.json` file. `--check` deletes
  nothing and reports those files as stale.

  The files cover one source. A run names every other source, and every other
  top-level section that is not empty, as not covered, and refuses a database
  that stores inherited roles.

  It refuses, before it writes or deletes a file, a source that may hold a
  credential inline, and the other cases
  `Authzura.Sources.Hasura.Dump` lists.

  Read the first dump before you commit it:
  `Authzura.Sources.Hasura.Dump` lists the secrets it does not catch.

  It prints names and paths, never metadata values:

      not covered: <name>    (a section or source the files leave out)
      deleted: <path>        (a stale file)

  and then the outcome:

      dumped N files
      unchanged              (--check: the files match the database)
      stale: <path>          (--check: one line per file that differs, is
                             missing or is extra)
      refused: <reason>
      failed: <reason>

  A `refused:` or `failed:` line goes to stderr, every other line to stdout.
  The task exits 1 when a file is stale or the run is refused or fails, and 0
  otherwise.

  ## Options

    * `--repo` (required) - the repo holding `hdb_catalog.hdb_metadata`. There
      is no `--metadata-repo`: name that repo here
    * `--dir` (required) - the directory to write to, created when missing
    * `--check` - compare the directory with the database and write nothing
    * `--source` - the Hasura source name (default: the configured
      `config :authzura, metadata_source:`, else `default`)
  """

  use Mix.Task

  alias Authzura.MixTask
  alias Authzura.Sources.Hasura.Dump

  @switches [repo: :string, dir: :string, check: :boolean, source: :string]
  @usage "usage: mix authzura.metadata.dump --repo MyApp.Repo --dir DIR [--check] [--source NAME]"

  @doc "Dumps or checks the directory; see the moduledoc."
  @impl Mix.Task
  @spec run([String.t()]) :: :ok
  def run(args) do
    {opts, %{}} = MixTask.parse!(args, @switches, [], @usage, [:dir])
    {repo, repo} = MixTask.boot!(opts[:repo], nil, @usage)
    source = MixTask.source(opts)
    dump = if opts[:check], do: &Dump.check/3, else: &Dump.write/3

    repo |> dump.(opts[:dir], source_name: source, output: &MixTask.print/1) |> finish(source)
  end

  defp finish({:ok, count}, _source), do: MixTask.print("dumped #{count} files")
  defp finish(:ok, _source), do: MixTask.print("unchanged")

  defp finish({:stale, paths}, _source) do
    Enum.each(paths, &MixTask.print("stale: " <> &1))
    exit({:shutdown, 1})
  end

  defp finish({:error, error}, source) do
    error |> line(source) |> MixTask.print()
    exit({:shutdown, 1})
  end

  defp line(:no_metadata, _source), do: "refused: the database stores no metadata"

  defp line(:source_not_found, source),
    do: "refused: no source named #{inspect(source)} in the stored metadata"

  defp line(:no_directory, _source), do: "refused: --dir is empty"

  defp line({:not_a_dump, dir}, source) do
    "refused: #{dir} is not a dump of source #{inspect(source)}: its source.json names " <>
      "another source, or it has no source.json and tables/ or functions/ holds .json files; " <>
      "use an empty directory, or the one that holds its source.json"
  end

  defp line({:unsafe_path, path}, _source),
    do: "refused: #{path} is a symbolic link, or not a plain file or folder"

  defp line({:database, _kind, line}, _source), do: line

  defp line(%struct{} = error, _source) when struct in [File.Error, File.RenameError],
    do: "failed: " <> Exception.message(error)

  defp line(error, _source), do: "refused: " <> Exception.message(error)
end
