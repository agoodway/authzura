defmodule Authzura.MixTask do
  @moduledoc false
  # Repo resolution, startup and argument parsing shared by the `authzura.*`
  # mix tasks.

  alias Authzura.Sources.Hasura.MigrationRunner
  alias Authzura.Store

  @hints %{
    hasura: "Check the repo's connection settings and that hdb_catalog exists.",
    native:
      "Check the repo's connection settings, that the native migration has run, and --prefix."
  }
  @unreadable [
    DBConnection.ConnectionError,
    :native_schema_not_installed,
    :undefined_table,
    :insufficient_privilege
  ]

  # A repo module named on the command line, raising when it is missing.
  defp repo!(nil, usage), do: Mix.raise("--repo is required. #{usage}")
  defp repo!(name, _usage), do: [name] |> Module.concat() |> loaded!()

  # `--metadata-repo`, defaulting to the data repo.
  defp metadata_repo(nil, repo, _usage), do: repo
  defp metadata_repo(name, _repo, usage), do: repo!(name, usage)

  @doc """
  Configures the host app, so its repo modules can be found, then resolves
  and starts the data repo named `name` and the metadata repo named
  `metadata_name` (default: the data repo).
  """
  @spec boot!(String.t() | nil, String.t() | nil, String.t()) :: {module(), module()}
  def boot!(name, metadata_name, usage) do
    Mix.Task.run("app.config")
    repo = repo!(name, usage)
    metadata_repo = metadata_repo(metadata_name, repo, usage)
    start([repo, metadata_repo])
    {repo, metadata_repo}
  end

  defp start(repos) do
    {:ok, _apps} = Application.ensure_all_started([:ecto_sql, :postgrex])
    repos |> Enum.uniq() |> Enum.each(&start_repo/1)
  end

  @doc "The `--source` of `opts`, by default the configured source."
  @spec source(keyword()) :: String.t()
  def source(opts), do: Keyword.get_lazy(opts, :source, &MigrationRunner.source_name/0)

  @doc """
  The bounded text of a load error, with a hint when the connection or the
  tables of the source failed.
  """
  @spec failure(term(), :hasura | :native) :: String.t()
  def failure(reason, source) do
    hint = if Store.error_kind(reason) in @unreadable, do: ". " <> @hints[source]
    "#{Store.error_text(reason)}#{hint}"
  end

  @doc "Prints a task line: `refused:` and `failed:` lines to stderr, every other line to stdout."
  @spec print(String.t()) :: :ok
  def print("refused: " <> _rest = line), do: Mix.shell().error(line)
  def print("failed: " <> _rest = line), do: Mix.shell().error(line)
  def print(line), do: Mix.shell().info(line)

  @doc """
  Prints the outcome of a policy dump or check and exits 1 when it is stale or
  refused. `error_line` words the errors of the dump itself; the errors every
  dump shares are worded here.
  """
  @spec finish_dump(term(), (term() -> String.t())) :: :ok
  def finish_dump({:ok, count}, _error_line), do: print("dumped #{count} files")
  def finish_dump(:ok, _error_line), do: print("unchanged")

  def finish_dump({:stale, paths}, _error_line) do
    Enum.each(paths, &print("stale: " <> &1))
    exit({:shutdown, 1})
  end

  def finish_dump({:error, error}, error_line) do
    error |> dump_line(error_line) |> print()
    exit({:shutdown, 1})
  end

  defp dump_line(:no_directory, _error_line), do: "refused: --dir is empty"

  defp dump_line({:unsafe_path, path}, _error_line),
    do: "refused: #{path} is a symbolic link, or not a plain file or folder"

  defp dump_line(%struct{} = error, _error_line) when struct in [File.Error, File.RenameError],
    do: "failed: " <> Exception.message(error)

  defp dump_line(error, error_line), do: error_line.(error)

  @doc "Raises the error a migration generator gives when Igniter is not a dependency."
  @spec igniter_missing!(String.t()) :: no_return()
  def igniter_missing!(task) do
    Mix.raise(
      "#{task} requires the optional :igniter dependency; add {:igniter, \"~> 0.8\"} to your deps. " <>
        "If Igniter was added after Authzura was compiled, run " <>
        "mix deps.clean authzura --build && mix deps.compile authzura"
    )
  end

  @doc """
  Parses `argv` strictly: `switches` and exactly the `positional` arguments,
  in order. A missing positional argument or `required` switch, or anything
  else, raises a usage error. Returns the options and the positional values
  by name.
  """
  @spec parse!([String.t()], keyword(), [atom()], String.t(), [atom()]) ::
          {keyword(), %{atom() => String.t()}}
  def parse!(argv, switches, positional, usage, required \\ []) do
    case OptionParser.parse(argv, strict: switches) do
      {options, values, []} when length(values) == length(positional) ->
        required!(options, required, usage)
        {options, positional |> Enum.zip(values) |> Map.new()}

      {_options, values, []} when length(values) < length(positional) ->
        missing = positional |> Enum.drop(length(values)) |> Enum.map_join(" ", &upcase/1)
        Mix.raise("#{missing} is required. #{usage}")

      _invalid ->
        Mix.raise("invalid arguments. #{usage}")
    end
  end

  @doc "The command-line spelling of the switch `name`: `:metadata_repo` is `--metadata-repo`."
  @spec flag(atom()) :: String.t()
  def flag(name), do: "--" <> String.replace(Atom.to_string(name), "_", "-")

  defp required!(options, required, usage) do
    case Enum.reject(required, &Keyword.has_key?(options, &1)) do
      [] -> :ok
      [name | _rest] -> Mix.raise("#{flag(name)} is required. #{usage}")
    end
  end

  defp upcase(name), do: name |> Atom.to_string() |> String.upcase()

  if Code.ensure_loaded?(Igniter.Mix.Task) do
    alias Igniter.Mix.Task.{Args, Info}

    @doc "Shared argument schema for migration generators."
    @spec migration_info(keyword()) :: Info.t()
    def migration_info(switches),
      do: %Info{group: :authzura, schema: switches, positional: [:name], required: [:repo]}

    @doc """
    Parses an Igniter task's `argv` with `parse!/5`: the switches, positional
    arguments and required switches of the task's `info/2`, plus Igniter's
    global options (`--yes`, `--dry-run`, ...).
    """
    @spec args!(module(), [String.t()], String.t()) :: Args.t()
    def args!(task, argv, usage) do
      %Info{schema: schema, positional: positional, required: required} = task.info(argv, nil)
      switches = Keyword.merge(schema, Info.global_options()[:switches])
      {options, values} = parse!(argv, switches, positional, usage, required)
      %Args{argv: argv, argv_flags: argv, positional: values, options: options}
    end
  end

  defp loaded!(repo) do
    case Code.ensure_loaded(repo) do
      {:module, ^repo} -> repo
      {:error, _reason} -> Mix.raise("Missing repo #{inspect(repo)}: module is not available")
    end
  end

  defp start_repo(repo) do
    case repo.start_link(pool_size: 2, log: false) do
      {:ok, _pid} ->
        :ok

      {:error, {:already_started, _pid}} ->
        :ok

      {:error, reason} ->
        Mix.raise("could not start #{inspect(repo)}: #{failure(reason, :hasura)}")
    end
  end
end
