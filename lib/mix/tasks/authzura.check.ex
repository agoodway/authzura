defmodule Mix.Tasks.Authzura.Check do
  @shortdoc "Checks Hasura or native permissions against the database"

  @moduledoc """
  Loads a Hasura v2 project's permissions, or with `--native` the native
  system policy, and reports what Authzura denies.

      mix authzura.check --repo MyApp.Repo [--metadata-repo MyApp.MetadataRepo] [--source NAME] [--strict]
      mix authzura.check --repo MyApp.Repo --native [--prefix authzura] [--strict]

  The task starts the repo (and the metadata repo, when given), then runs
  `Authzura.Sources.Hasura.load/1` (its native counterpart with
  `--native`) and `Authzura.Validator`, exactly as an instance does at boot.
  It only reads.

  Every diagnostic is printed on one line:

      severity role schema.table operation path: reason

  A function diagnostic prints `fn:schema.name` in the table position.

  With `--native` the role prints as its name, not its id.

  Parts a diagnostic does not carry print as `-`. The last line counts the
  tables, select permissions, denied select permissions, warnings and, when
  there are any, denied writes. No metadata is printed.

  A `deny` means that role, table and operation is refused at runtime. A
  `warning` is a narrower loss, such as a relationship that cannot be
  preloaded or a write permission Authzura cannot parse.

  A problem in an insert, update or delete permission (`validate_input`, an
  operator Authzura does not read) denies that write as a `warning`, although
  Hasura still honours the rule. Only `--strict` makes the task exit 1 for it,
  so run it with `--strict` and read every line before you take metadata over
  from Hasura (see the Metadata migrations guide).

  The task exits 1 when any permission or relationship is denied (a `deny`
  diagnostic), with `--native` also when a write is denied, or when the load
  itself fails (only a bounded error kind is printed, never the raw reason),
  and 0 otherwise. `--strict` also exits 1 on warnings.

  Example output:

      deny editor public.users select filter.nonexistent: {:unknown_field, "nonexistent"}
      2 tables, 2 select permissions, 0 functions, 1 denied, 0 warnings

  Run it against your real metadata before you depend on it, and in CI after
  every metadata change.

  ## Options

    * `--repo` (required) - the data repo, as the instance's `:repo`: the repo
      holding the data tables
    * `--metadata-repo` - the repo holding `hdb_catalog.hdb_metadata`
      (default: `--repo`)
    * `--source` - the Hasura source name (default: the configured
      `config :authzura, metadata_source:`, else `default`)
    * `--native` - check the native system policy; it cannot be combined with
      `--metadata-repo` or `--source`
    * `--prefix` - the native schema (default `authzura`); only with `--native`
    * `--strict` - fail on warnings too
  """

  # `test/fixtures/host_app` is a tiny host project this task is run from
  # (`mix test --only host_app`, excluded by default because it compiles the
  # dependencies); it guards that `--repo` resolves in an app whose modules the
  # task itself compiles.
  use Mix.Task

  alias Authzura.Adapters.Postgres
  alias Authzura.DiagnosticFormat
  alias Authzura.MixTask
  alias Authzura.Model.{Diagnostic, Snapshot}
  alias Authzura.Sources.{Hasura, Native}
  alias Authzura.Validator

  @switches [
    repo: :string,
    metadata_repo: :string,
    source: :string,
    strict: :boolean,
    native: :boolean,
    prefix: :string
  ]
  @usage "usage: mix authzura.check --repo MyApp.Repo [--metadata-repo R] [--source NAME] [--strict] [--native [--prefix P]]"

  @doc "Runs the check; see the moduledoc."
  @impl Mix.Task
  @spec run([String.t()]) :: :ok
  def run(args) do
    {opts, %{}} = MixTask.parse!(args, @switches, [], @usage)

    native? = Keyword.get(opts, :native, false)
    options!(opts, native?)

    {repo, metadata_repo} =
      MixTask.boot!(Keyword.get(opts, :repo), Keyword.get(opts, :metadata_repo), @usage)

    native?
    |> load(opts, repo, metadata_repo)
    |> validated()
    |> report(Keyword.get(opts, :strict, false), if(native?, do: :native, else: :hasura))
    |> finish()
  end

  # `--prefix` belongs to `--native`, `--source` and `--metadata-repo` to Hasura.
  defp options!(opts, native?) do
    cond do
      native? and (opts[:source] || opts[:metadata_repo]) ->
        Mix.raise("--native cannot be combined with --source or --metadata-repo. #{@usage}")

      not native? and opts[:prefix] ->
        Mix.raise("--prefix is used only with --native. #{@usage}")

      true ->
        :ok
    end
  end

  defp load(native?, opts, repo, metadata_repo) do
    if native?,
      do: Native.load([repo: repo] ++ Keyword.take(opts, [:prefix])),
      else:
        Hasura.load(
          repo: metadata_repo,
          data_repo: repo,
          source_name: MixTask.source(opts)
        )
  end

  # The Store validates what a source loads; the task does the same.
  defp validated({:ok, %Snapshot{} = snapshot}), do: {:ok, Validator.validate(snapshot, Postgres)}
  defp validated(error), do: error

  # Reporting.

  # Hasura still honours a write that Authzura denies; nothing honours a native one.
  defp report({:ok, %Snapshot{} = snapshot}, strict?, source) do
    diagnostics = Snapshot.named_diagnostics(snapshot)
    DiagnosticFormat.report(%{snapshot | diagnostics: diagnostics}, &Mix.shell().info(&1))

    Enum.any?(diagnostics, &fails?(&1, strict?)) or
      (source == :native and Snapshot.denied(snapshot) != [])
  end

  defp report({:error, reason}, _strict?, source) do
    Mix.shell().error("load failed: #{MixTask.failure(reason, source)}")
    true
  end

  defp fails?(%Diagnostic{severity: :deny}, _strict?), do: true
  defp fails?(%Diagnostic{severity: :warning}, strict?), do: strict?

  defp finish(false), do: :ok
  defp finish(true), do: exit({:shutdown, 1})
end
