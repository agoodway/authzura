if Code.ensure_loaded?(Igniter.Mix.Task) do
  defmodule Mix.Tasks.Authzura.Metadata.Convert do
    @shortdoc "Converts a Hasura metadata directory into a baseline Ecto migration"

    @moduledoc """
    Converts a Hasura v2 metadata directory into one Ecto migration that
    creates the same metadata with `Authzura.Migration.baseline/2`.

        mix authzura.metadata.convert --dir hasura/metadata --repo MyApp.Repo [--yes]

    It is an [Igniter](https://hexdocs.pm/igniter) task, so it needs
    `{:igniter, "~> 0.8"}` in the host project's deps, as well as
    `{:yaml_elixir, "~> 2.12"}`. The task:

      1. reads the directory and normalizes it, with the repo's stored row as
         the normalizer's baseline so stored order is kept;
      2. refuses a directory holding anything the migration helpers do not
         write: actions, custom types, inherited roles and every other
         unsupported section, each named in the refusal;
      3. builds the baseline steps, refuses a `validate_input` header with a
         literal `value`, a `validate_input` URL with userinfo or a query
         string, and an inline `database_url` or password in them (the steps
         are written to a file), and replays them onto an empty document,
         requiring the result to equal the normalized document;
      4. validates the document against the configured source
         (`config :authzura, metadata_source:`, default `"default"`) and
         refuses on a deny;
      5. writes `<timestamp>_authzura_metadata_baseline.exs` into the repo's
         migrations directory with `Igniter.Libs.Ecto.gen_migration/4`, and
         refuses when that migration already exists.

    Igniter shows the file and asks before writing it; `--yes` writes without
    asking. A refusal is listed as an Igniter issue and nothing is written.
    Validation lines go to stdout, and a `refused:` or `failed:` line from
    reading or validating the directory to stderr.

    After it writes the file, it lists the next steps: set
    `config :authzura, metadata: :migrations`, read `create:` from
    configuration (false in production, true only where new databases are
    built), run `mix ecto.migrate`, and
    delete the YAML directory. The task refuses once `metadata: :migrations` is
    set, so run it first. For the order to follow on a production database, one
    `create:` setting read from configuration that serves every environment, and
    what to do for each refusal, see the Metadata migrations guide, "Moving
    from a metadata directory".

    ## Options

      * `--dir` (required) - the Hasura metadata directory
      * `--repo` (required) - the repo holding the tables and `hdb_catalog`
    """

    use Igniter.Mix.Task

    alias Authzura.{DiagnosticFormat, MixTask}
    alias Authzura.Sources.Hasura.{Apply, MigrationFile, MigrationRunner, Project, Transition}
    alias Authzura.Sources.Hasura.Normalize
    alias Authzura.Sources.Hasura.Normalize.Sections
    alias Authzura.Sources.Hasura.Secrets
    alias Authzura.Sources.Hasura.Transition.Baseline, as: BaselineSteps
    alias Igniter.Libs.Ecto, as: IgniterEcto
    alias Igniter.Mix.Task.Info

    @switches [dir: :string, repo: :string]
    @usage "usage: mix authzura.metadata.convert --dir DIR --repo MyApp.Repo [--yes]"
    @name "authzura_metadata_baseline"
    # Actions and custom types are refused by `Project.read/2` already.
    @unsupported_keys ["inherited_roles"]

    @impl Igniter.Mix.Task
    def info(_argv, _composing_task),
      do: %Info{group: :authzura, schema: @switches, required: [:dir, :repo]}

    @impl Igniter.Mix.Task
    def parse_argv(argv), do: MixTask.args!(__MODULE__, argv, @usage)

    @impl Igniter.Mix.Task
    def igniter(igniter) do
      opts = igniter.args.options
      dir = Keyword.fetch!(opts, :dir)
      {repo, _metadata_repo} = MixTask.boot!(Keyword.fetch!(opts, :repo), nil, @usage)
      source = MigrationRunner.source_name()

      case convert(dir, repo, source, Application.get_env(:authzura, :metadata)) do
        {:ok, steps} ->
          igniter
          |> IgniterEcto.gen_migration(repo, @name,
            body: MigrationFile.body(steps, :baseline),
            on_exists:
              {:error,
               "refused: the #{@name} migration already exists; a database takes one baseline"}
          )
          |> Igniter.add_notice(next_steps(dir))

        {:error, message} ->
          Igniter.add_issue(igniter, message)
      end
    end

    defp convert(dir, repo, source, metadata) do
      with {:ok, candidate} <- read(dir),
           {:ok, %{document: document, diagnostics: diagnostics}} <-
             prepare(candidate, repo, source, metadata),
           :ok <- supported(document),
           steps = BaselineSteps.steps(document),
           :ok <- no_secrets(steps),
           :ok <- replayed(steps, document),
           :ok <- denied(diagnostics) do
        {:ok, steps}
      end
    end

    defp read(dir) do
      case Project.read(dir) do
        {:ok, candidate} ->
          {:ok, candidate}

        {:error, %Project.Error{kind: :actions_present, file: file, sections: sections}} ->
          unsupported(sections, " (defined in #{Path.basename(file)})")

        {:error, %Project.Error{} = error} ->
          {:error, "refused: " <> Exception.message(error)}
      end
    end

    # The shared load stages of `metadata apply`: stored baseline, normalize,
    # validated source, validation. They print their own lines, the refusal
    # included.
    defp prepare(candidate, repo, source, metadata) do
      opts = [
        repo: repo,
        data_repo: repo,
        source_name: source,
        metadata: metadata,
        output: &MixTask.print/1
      ]

      case Apply.prepare(candidate, opts) do
        {:ok, prepared} ->
          {:ok, prepared}

        {:error, :reported} ->
          {:error, "refused: the metadata did not load; the reason is printed above"}
      end
    end

    # Refuses what the migration helpers do not write.
    defp supported(document) do
      case Enum.reject(@unsupported_keys, &Sections.empty?(Map.get(document, &1))) do
        [] ->
          :ok

        present ->
          unsupported(present, "")
      end
    end

    # Names the `sections` the converter does not write, and `where` they are
    # defined; it has no option to skip them.
    defp unsupported(sections, where),
      do:
        {:error,
         "refused: #{Enum.join(sections, ", ")} are not supported by the converter#{where}. " <>
           "Remove them from the metadata directory before converting"}

    # The steps are written to a file, so no value in them may be a secret.
    defp no_secrets(steps) do
      with {:error, %Normalize.Error{} = error} <- Secrets.steps(steps),
           do: {:error, "refused: #{Exception.message(error)}. #{Secrets.way_out()}"}
    end

    defp replayed(steps, document) do
      case Transition.replay(steps) do
        {:ok, ^document} ->
          :ok

        {:error, %Transition.Error{} = error} ->
          {:error,
           "refused: the baseline steps do not rebuild the normalized document: " <>
             Exception.message(error)}

        _other ->
          {:error, "refused: the baseline steps do not rebuild the normalized document"}
      end
    end

    defp denied(diagnostics) do
      case DiagnosticFormat.denied(diagnostics) do
        :ok -> :ok
        {:denied, line} -> {:error, "refused: " <> line}
      end
    end

    defp next_steps(dir) do
      """
      next steps:
        1. set `config :authzura, metadata: :migrations` in your config
        2. in the migration, read `create:` from configuration, for example
           `create: Application.get_env(:my_app, :create_metadata, false)`:
           false in production, where the database already stores its metadata
           and the baseline only confirms it, and true only where new
           databases are built
        3. run `mix ecto.migrate`
        4. delete the YAML directory #{dir}\
      """
    end
  end
else
  defmodule Mix.Tasks.Authzura.Metadata.Convert do
    @shortdoc "Requires the optional Igniter dependency"

    @moduledoc """
    Converts a Hasura metadata directory into a baseline Ecto migration. It
    runs on Igniter: add `{:igniter, "~> 0.8"}` to your deps to use it.
    """

    use Mix.Task

    @impl Mix.Task
    def run(_args), do: Authzura.MixTask.igniter_missing!("authzura.metadata.convert")
  end
end
