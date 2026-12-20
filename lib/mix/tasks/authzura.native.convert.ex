if Code.ensure_loaded?(Igniter.Mix.Task) do
  defmodule Mix.Tasks.Authzura.Native.Convert do
    @shortdoc "Converts the stored Hasura permissions into a native migration"

    @moduledoc """
    Writes one Ecto migration that creates, in the native tables, the
    permission rules of the Hasura metadata stored in the database.

        mix authzura.native.convert --repo MyApp.Repo [--prefix authzura] [--source NAME] [--accept-warning KIND]... [--yes]

    It is an [Igniter](https://hexdocs.pm/igniter) task, so it needs
    `{:igniter, "~> 0.8"}` in the host project's deps. It reads
    `hdb_catalog.hdb_metadata` and the tables of `--repo` and writes nothing to
    the database. The file is
    `<timestamp>_convert_hasura_permissions_to_native.exs` in the repo's
    migrations directory. Igniter shows it and asks before writing it; `--yes`
    writes without asking.

    The migration creates every rule with one
    `Authzura.Native.Migration.transition/2`. Its last line,
    `check_hasura_equivalence/1`, compares the result with the Hasura metadata
    of the database it runs on and rolls everything back when they differ, so
    a database whose rules are not the ones converted refuses the migration.
    Install the native schema in an earlier migration.

    The rules are those the Hasura source enforces for one source: its tracked
    tables and functions, relationships, permissions and execute grants. A
    relationship on a foreign key is written with its columns, and a `"*"`
    column list becomes the columns the table has now.

    ## Output

    One `ignored: <kind> <schema.table> <role>` line for each setting that
    Hasura applies and Authzura does not (computed field grants, subscription
    root fields and custom GraphQL names), and one `not read: <path>` line for
    each other part of the document the task does not read, such as another
    source, actions, remote relationships or event triggers. Then the number of
    roles, tables, functions, relationships, permissions and function grants.

    ## What is refused

    One refusal stops the conversion: the task writes no file, prints every
    refusal as a `refused:` line and exits with status 1. No line holds a value
    of a rule. The line starts with what is refused:

      * `denied` - a rule Authzura refuses to load, or a write permission with
        any problem
      * `table`, `function` or `relationship` - the database does not have it
      * `warning` - a warning that was not accepted. The line ends with the kind
        to pass to `--accept-warning`
      * `inherited_roles` - the document has inherited roles
      * `insert_columns` - an insert permission has no `columns`. Hasura allows
        every column there and Authzura none, so list the columns in Hasura
      * `role_name` - the native schema does not take the role's name, which
        must match `^[a-z][a-z0-9_]*$`. Rename the role in Hasura
      * `unencodable` - the permission has no native form that reads back as the
        same rule: a relationship or column in its filter is named `and`, `or`,
        `not` or `exists`, its row limit is over 2147483647, or `jsonb` changes
        a value in it. Change the permission in Hasura

    A document that holds several sources is refused without `--source`, and so
    is an existing migration of the same name. `mix authzura.check` prints the
    path and whole reason of a denial or warning.

    ## Options

      * `--repo` (required) - the repo holding the tables and `hdb_catalog`
      * `--prefix` - the schema of the native tables (default `authzura`)
      * `--source` - the Hasura source (default: the configured
        `config :authzura, metadata_source:`, else `default`). Required when the
        document holds several. The migration's check names it
      * `--accept-warning KIND` - convert despite every warning of this kind,
        such as `computed_fields` (a setting that is left out) or
        `unsupported_key_kind` (a relationship that cannot be preloaded). Repeat
        it for each kind. It never accepts a denial, and is written into the
        migration's check
    """

    use Igniter.Mix.Task

    alias Authzura.{Compare, Convert, MixTask}
    alias Authzura.Compare.Difference
    alias Authzura.Sources.Hasura.{Metadata, MigrationFile}
    alias Authzura.Validator
    alias Igniter.Libs.Ecto, as: IgniterEcto
    alias Igniter.Mix.Task.Info

    @switches [
      repo: :string,
      prefix: :string,
      source: :string,
      accept_warning: :keep
    ]
    @usage "usage: mix authzura.native.convert --repo MyApp.Repo [--prefix authzura] [--source NAME] [--accept-warning KIND]... [--yes]"
    @next_steps %{
      insert_columns: "list the columns of the insert permission in Hasura, then convert again",
      role_name:
        "rename the role in Hasura to lowercase letters, digits and underscores, starting with a letter, then convert again",
      unencodable:
        "change the permission in Hasura (see `mix help authzura.native.convert`), then convert again"
    }
    @check_comment "# Delete the line below once every database with real rules has run this migration."
    @name "convert_hasura_permissions_to_native"

    @impl Igniter.Mix.Task
    def info(_argv, _composing_task),
      do: %Info{group: :authzura, schema: @switches, required: [:repo]}

    @impl Igniter.Mix.Task
    def parse_argv(argv), do: MixTask.args!(__MODULE__, argv, @usage)

    @impl Igniter.Mix.Task
    def igniter(igniter) do
      opts = igniter.args.options
      {repo, _metadata_repo} = MixTask.boot!(Keyword.fetch!(opts, :repo), nil, @usage)
      accept = accepted(opts)

      case Convert.steps(repo, [source_name: opts[:source]] ++ accept) do
        {:ok, converted} ->
          prefix = Keyword.take(opts, [:prefix])
          check = prefix ++ [source_name: converted.source] ++ accept
          igniter |> write(repo, converted.steps, prefix, check) |> report(converted)

        {:error, {:refused, refusals}} ->
          refuse(Enum.map(refusals, &refused/1) ++ next_steps(refusals))

        {:error, {:several_sources, names}} ->
          refuse([
            "refused: the metadata holds the sources #{Enum.join(names, ", ")}; name one with --source"
          ])

        {:error, reason} ->
          refuse(["failed: the rules were not read: " <> MixTask.failure(reason, :hasura)])
      end
    end

    # `[]`, or the option with every kind the flags name.
    defp accepted(opts) do
      case opts |> Keyword.get_values(:accept_warning) |> Enum.uniq() do
        [] -> []
        names -> [accept_warnings: Enum.map(names, &kind/1)]
      end
    end

    # The kinds are atoms of the modules that report them. A refusal prints one
    # as an atom, so its colon may come along.
    defp kind(name) do
      Enum.each([Metadata, Validator], &Code.ensure_loaded!/1)
      name |> String.trim_leading(":") |> String.to_existing_atom()
    rescue
      ArgumentError -> Mix.raise("unknown --accept-warning kind. #{@usage}")
    end

    defp write(igniter, repo, steps, prefix, check) do
      body =
        MigrationFile.body(steps, :change,
          helpers: :native,
          source: prefix,
          then: "#{@check_comment}\n  check_hasura_equivalence(#{arguments(check)})"
        )

      IgniterEcto.gen_migration(igniter, repo, @name,
        body: body,
        on_exists: {:error, "refused: a #{@name} migration already exists"}
      )
    end

    # Keyword arguments as written in a call, without the list's brackets.
    defp arguments(opts), do: opts |> inspect(limit: :infinity) |> String.slice(1..-2//1)

    defp report(%{issues: []} = igniter, %{counts: counts} = converted) do
      Enum.each(converted.ignored, fn %{kind: kind, table: table, role: role} ->
        MixTask.print("ignored: " <> words([kind, Metadata.label(table), role]))
      end)

      Enum.each(converted.unread, &MixTask.print("not read: " <> &1))

      MixTask.print(
        "#{counts.roles} roles, #{counts.tables} tables, #{counts.functions} functions, " <>
          "#{counts.relationships} relationships, #{counts.permissions} permissions, " <>
          "#{counts.function_grants} function grants"
      )

      Igniter.add_notice(igniter, "review the migration, then run `mix ecto.migrate`")
    end

    defp report(%{issues: issues}, _converted), do: refuse(issues)

    defp refused(%Difference{} = found), do: "refused: " <> Compare.line(found)

    defp refused(%{reason: reason, role: role, table: table, operation: operation}),
      do: "refused: " <> words([reason, role, table && Metadata.label(table), operation])

    defp next_steps(refusals) do
      for reason <- Enum.uniq(for %{reason: reason} <- refusals, do: reason),
          {:ok, step} <- [Map.fetch(@next_steps, reason)],
          do: "next step for #{reason}: " <> step
    end

    defp words(parts), do: parts |> Enum.reject(&is_nil/1) |> Enum.join(" ")

    # Igniter ends with status 0 when a task adds an issue.
    @spec refuse([String.t()]) :: no_return()
    defp refuse(lines) do
      Enum.each(lines, fn line -> Mix.shell().error(line) end)
      exit({:shutdown, 1})
    end
  end
else
  defmodule Mix.Tasks.Authzura.Native.Convert do
    @shortdoc "Requires the optional Igniter dependency"

    @moduledoc """
    Converts the stored Hasura permissions into a native migration. It runs on
    Igniter: add `{:igniter, "~> 0.8"}` to your deps to use it.
    """

    use Mix.Task

    @impl Mix.Task
    def run(_args), do: Authzura.MixTask.igniter_missing!("authzura.native.convert")
  end
end
