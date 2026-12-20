defmodule Mix.Tasks.Authzura.Native.Dump do
  @shortdoc "Writes the native system policy to readable JSON files"

  @moduledoc """
  Writes the native system policy to JSON files, one per table and function,
  for people to read and review.

      mix authzura.native.dump --repo MyApp.Repo --dir DIR [--prefix authzura] [--check]

  The task starts the repo and runs `Authzura.Native.Dump.write/3`, or
  `Authzura.Native.Dump.check/3` with `--check`. It only reads the database.

  It writes `roles.json`, `tables/<schema>.<table>.json` and
  `functions/<schema>.<function>.json` under `--dir`. Writing owns the
  `tables/` and `functions/` folders there: any other `.json` file directly
  inside them is deleted, and so is a `.authzura-tmp` file an interrupted run
  left. It refuses a directory whose `roles.json` this task did not write, that
  holds such files but no `roles.json`, or that holds the `source.json` of a
  metadata dump.
  `--check` deletes nothing and reports those files as stale.

  It prints names and paths, never policy values:

      deleted: <path>        (a stale file)
      dumped N files
      unchanged              (--check: the files match the database)
      stale: <path>          (--check: one line per file that differs, is
                              missing, or is no longer owned; exit 1)

  A refusal or failure prints one `refused:` or `failed:` line and exits 1.

  ## Options

    * `--repo` (required) - the repo holding the native policy
    * `--dir` (required) - the directory of the files
    * `--prefix` - the native schema (default `authzura`)
    * `--check` - compare instead of write
  """

  use Mix.Task

  alias Authzura.MixTask
  alias Authzura.Native.Dump

  @switches [repo: :string, dir: :string, prefix: :string, check: :boolean]
  @usage "usage: mix authzura.native.dump --repo MyApp.Repo --dir DIR [--prefix P] [--check]"

  @doc "Dumps or checks the directory; see the moduledoc."
  @impl Mix.Task
  @spec run([String.t()]) :: :ok
  def run(args) do
    {opts, %{}} = MixTask.parse!(args, @switches, [], @usage, [:dir])
    {repo, repo} = MixTask.boot!(opts[:repo], nil, @usage)
    dump = if opts[:check], do: &Dump.check/3, else: &Dump.write/3

    repo
    |> dump.(opts[:dir], Keyword.take(opts, [:prefix]) ++ [output: &MixTask.print/1])
    |> MixTask.finish_dump(&line/1)
  end

  defp line({:not_a_dump, dir}) do
    "refused: #{dir} is not a native policy dump: its roles.json is another file, it has none " <>
      "and tables/ or functions/ holds .json files, or it holds a metadata dump's source.json; " <>
      "use an empty directory, or the one that holds the dump's roles.json"
  end

  defp line({:unsafe_name, kind}),
    do: "refused: a #{kind} name holds more than ASCII letters, digits and _"

  defp line({:name_clash, kind}),
    do: "refused: two #{kind}s would be written to one file, ignoring letter case"

  defp line({:invalid_json, %{role: role, table: {schema, table}, operation: operation}}) do
    "failed: a number in the #{operation} permission of role #{role} on #{schema}.#{table} " <>
      "has too many digits to read exactly (at most 34 with a decimal point or an exponent, " <>
      "1,024 in a whole number)"
  end

  defp line(reason), do: "failed: " <> MixTask.failure(reason, :native)
end
