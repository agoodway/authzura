if Code.ensure_loaded?(Igniter.Mix.Task) do
  defmodule Mix.Tasks.Authzura.Gen.MetadataMigration do
    @shortdoc "Writes a metadata migration, filling its starting state from the database"

    @moduledoc """
    Writes an Ecto migration that edits Hasura v2 metadata with
    `Authzura.Migration.transition/1`, reading the current values from the live
    `hdb_catalog.hdb_metadata` row so nobody types a starting value by hand.

        mix authzura.gen.metadata_migration NAME --repo MyApp.Repo [addresses] [--drop] [--yes]

    It is an [Igniter](https://hexdocs.pm/igniter) task, so it needs
    `{:igniter, "~> 0.8"}` in the host project's deps. The file is written
    into the repo's migrations directory with
    `Igniter.Libs.Ecto.gen_migration/4`, which names it
    `<timestamp>_NAME.exs` and, when a migration named `NAME` already exists,
    takes the next free name (`NAME_1`, ...). Igniter shows the file and asks
    before writing it; `--yes` writes without asking.

    Each address flag becomes one step, in the order given. `from:` is the
    value stored now (`:absent` when there is none) and `to:` is a copy for you
    to edit. An address with no stored value has `to: :absent` too, so fill in
    the `to:` before migrating. With no address the file holds `transition([])`.

    After a drop it warns once per permission left behind that no longer
    validates (it uses a dropped relationship, or `_exists` on a dropped table).
    Such a permission is never dropped or rewritten for you: edit or drop it in
    the same migration.

    Every step goes into one `transition/1`, so the whole edit is validated
    once and rolls back as one unit, which a drop needs: its intermediate states
    would not validate on their own.

    ## Addresses

    A table or function is `schema.name`. Flags repeat.

      * `--source NAME` - the source's own value; `NAME` must be the configured
        source (`config :authzura, metadata_source:`, default `default`)
      * `--table s.t` - a table's own value
      * `--permission s.t:op:role` - `op` is `select`, `insert`, `update` or
        `delete`
      * `--relationship s.t:object|array:name`
      * `--function s.f`
      * `--function-permission s.f:role`

    An address on another source is refused: a migration validates one source.

    ## Dropping

    `--drop` sets every `to:` to `:absent` and adds the objects a drop must
    take with it, because a step never cascades. Dropping a table first drops
    its permissions, then its relationships and the relationships of other
    tables that resolve to it (read from the metadata and the database's
    foreign keys, so a foreign key on the relationship's own column is found);
    dropping a function first drops its function permissions, highest index
    first, each with `at:`. A source is never dropped.

    ## Options

      * `NAME` (required) - the migration name
      * `--repo` (required) - the repo holding the tables and `hdb_catalog`
      * `--drop` - drop the addressed objects and their dependents

    A refusal is listed as an Igniter issue and nothing is written.
    """

    use Igniter.Mix.Task

    alias Authzura.{Migration, MixTask}

    alias Authzura.Sources.Hasura.{
      Catalog,
      Metadata,
      MigrationFile,
      MigrationGenerator,
      MigrationRunner,
      Secrets,
      Transition
    }

    alias Authzura.Sources.Hasura.Catalog.Baseline
    alias Igniter.Libs.Ecto, as: IgniterEcto

    @address_switches [
      source: :keep,
      table: :keep,
      permission: :keep,
      relationship: :keep,
      function: :keep,
      function_permission: :keep
    ]
    @switches [repo: :string, drop: :boolean] ++ @address_switches
    @usage "usage: mix authzura.gen.metadata_migration NAME --repo MyApp.Repo [--source NAME] [--table s.t] [--permission s.t:op:role] [--relationship s.t:object|array:name] [--function s.f] [--function-permission s.f:role] [--drop] [--yes]"
    @operations Map.new(Metadata.operations(), fn {_section, op} -> {Atom.to_string(op), op} end)
    @kinds Map.new(Metadata.relationship_sections(), fn {_section, kind} ->
             {Atom.to_string(kind), kind}
           end)

    @impl Igniter.Mix.Task
    def info(_argv, _composing_task),
      do: MixTask.migration_info(@switches)

    @impl Igniter.Mix.Task
    def parse_argv(argv), do: MixTask.args!(__MODULE__, argv, @usage)

    @impl Igniter.Mix.Task
    def igniter(igniter) do
      opts = igniter.args.options
      {repo, _metadata_repo} = MixTask.boot!(Keyword.fetch!(opts, :repo), nil, @usage)
      source = MigrationRunner.source_name()
      addresses = addresses(opts, source)

      case generate(repo, addresses, Keyword.get(opts, :drop, false), source) do
        {:ok, steps, broken} ->
          body = MigrationFile.body(steps, :change, comment: comment(steps))

          igniter
          |> IgniterEcto.gen_migration(repo, igniter.args.positional.name, body: body)
          |> then(&Enum.reduce(broken, &1, fn address, acc -> warn_broken(acc, address) end))
          |> Igniter.add_notice("edit the to: values, then run `mix ecto.migrate`")

        {:error, message} ->
          Igniter.add_issue(igniter, message)
      end
    end

    # The address flags in the order given, as `{flag, value}` pairs resolved
    # to transition addresses. A name other than the configured source refuses
    # at generation time, so it stays in the list as `{:other_source, name}`.
    defp addresses(opts, source) do
      for {flag, value} <- opts, Keyword.has_key?(@address_switches, flag) do
        address(flag, value, source)
      end
    end

    defp address(:source, name, source) when name == source, do: {:source, source}
    defp address(:source, name, _source), do: {:other_source, name}
    defp address(:table, value, source), do: {:table, source, qualified!(:table, value, value)}

    defp address(:function, value, source),
      do: {:function, source, qualified!(:function, value, value)}

    defp address(:permission, value, source) do
      case String.split(value, ":", parts: 3) do
        [table, op, role] when is_map_key(@operations, op) and role != "" ->
          {:permission, source, qualified!(:permission, table, value), @operations[op], role}

        _other ->
          malformed!(:permission, value, "schema.table:select|insert|update|delete:role")
      end
    end

    defp address(:relationship, value, source) do
      case String.split(value, ":", parts: 3) do
        [table, kind, name] when is_map_key(@kinds, kind) and name != "" ->
          {:relationship, source, qualified!(:relationship, table, value), @kinds[kind], name}

        _other ->
          malformed!(:relationship, value, "schema.table:object|array:name")
      end
    end

    defp address(:function_permission, value, source) do
      case String.split(value, ":", parts: 2) do
        [function, role] when role != "" ->
          {:function_permission, source, qualified!(:function_permission, function, value), role}

        _other ->
          malformed!(:function_permission, value, "schema.function:role")
      end
    end

    defp qualified!(flag, text, whole) do
      case Migration.parse_qualified(text) do
        {:ok, qualified} -> qualified
        :error -> malformed!(flag, whole, "a schema.name")
      end
    end

    @spec malformed!(atom(), String.t(), String.t()) :: no_return()
    defp malformed!(flag, value, expected),
      do: Mix.raise("#{MixTask.flag(flag)} #{inspect(value)} is not #{expected}. #{@usage}")

    defp generate(repo, addresses, drop?, source) do
      with :ok <- one_source(addresses, source),
           {:ok, document} <- live(repo) do
        case MigrationGenerator.steps(repo, document, addresses, drop?, source) do
          {:ok, steps, broken} -> rendered(steps, broken)
          {:error, :refused, message} -> {:error, "refused: " <> message}
          {:error, _kind, message} -> {:error, "failed: " <> message}
        end
      end
    end

    # The steps are written to a file and shown, so no value in them may be a secret.
    defp rendered(steps, broken) do
      case Secrets.steps(steps) do
        :ok -> {:ok, steps, broken}
        {:error, error} -> {:error, "refused: #{Exception.message(error)}. #{Secrets.way_out()}"}
      end
    end

    defp one_source(addresses, source) do
      case Enum.find(addresses, &match?({:other_source, _name}, &1)) do
        {:other_source, name} ->
          {:error,
           "refused: source #{inspect(name)} is not the configured source #{inspect(source)}; " <>
             "a migration validates one source"}

        nil ->
          :ok
      end
    end

    defp live(repo) do
      case Catalog.baseline(repo) do
        {:ok, %Baseline{document: document}} -> {:ok, document}
        {:error, %Catalog.Error{} = error} -> {:error, "refused: " <> Exception.message(error)}
      end
    end

    defp warn_broken(igniter, address),
      do:
        Igniter.add_warning(
          igniter,
          "permission #{Transition.label(address)} uses a dropped relationship or table; " <>
            "edit or drop it in this migration"
        )

    # Steps with both sides absent have no stored object to copy.
    defp comment(steps),
      do: steps |> Enum.any?(&both_absent?/1) |> fill_in()

    defp both_absent?({_address, opts}), do: opts[:from] == :absent and opts[:to] == :absent

    defp fill_in(true),
      do:
        "A step with from: :absent and to: :absent has no stored object: fill in to: with the value to create."

    defp fill_in(false), do: nil
  end
else
  defmodule Mix.Tasks.Authzura.Gen.MetadataMigration do
    @shortdoc "Requires the optional Igniter dependency"

    @moduledoc """
    Writes a metadata migration, filling its starting state from the
    database. It runs on Igniter: add `{:igniter, "~> 0.8"}` to your deps to
    use it.
    """

    use Mix.Task

    @impl Mix.Task
    def run(_args), do: Authzura.MixTask.igniter_missing!("authzura.gen.metadata_migration")
  end
end
