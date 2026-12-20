if Code.ensure_loaded?(Igniter.Mix.Task) do
  defmodule Mix.Tasks.Authzura.Gen.NativeMigration do
    @shortdoc "Generates a system policy migration from live native rows"
    @moduledoc """
    Generates an Ecto migration using `Authzura.Native.Migration`.
    The optional Igniter dependency is required.

        mix authzura.gen.native_migration NAME --repo MyApp.Repo [--prefix authzura] [addresses] [--drop]

    Address flags can be repeated. Use `--role reader`, `--table public.posts`,
    `--permission reader:public.posts:select`,
    `--relationship public.posts:object:author`, `--function public.search` or
    `--function-permission public.search:reader`. Each step copies the current
    row into both `from:` and `to:`. Edit `to:` before migrating. A missing
    row is represented by `:absent`.

    With `--drop`, the migration also drops dependent system grants and
    relationships first, including the grants of a dropped function. It never removes tenant roles or assignments.
    """

    use Igniter.Mix.Task

    alias Authzura.{Migration, MixTask}
    alias Authzura.Native.Migration.Runner
    alias Authzura.Source
    alias Authzura.Sources.Hasura.MigrationFile
    alias Authzura.Sources.Native.Loader
    alias Authzura.Store
    alias Igniter.Libs.Ecto, as: IgniterEcto

    @addresses [
      role: :keep,
      table: :keep,
      permission: :keep,
      relationship: :keep,
      function: :keep,
      function_permission: :keep
    ]
    @switches [repo: :string, prefix: :string, drop: :boolean] ++ @addresses
    @usage "usage: mix authzura.gen.native_migration NAME --repo MyApp.Repo [--prefix authzura] [--role name] [--table s.t] [--permission role:s.t:op] [--relationship s.t:kind:name] [--function s.f] [--function-permission s.f:role] [--drop]"

    @impl Igniter.Mix.Task
    def info(_argv, _composing_task),
      do: MixTask.migration_info(@switches)

    @impl Igniter.Mix.Task
    def parse_argv(argv), do: MixTask.args!(__MODULE__, argv, @usage)

    @impl Igniter.Mix.Task
    def igniter(igniter) do
      opts = igniter.args.options

      addresses =
        for {key, value} <- opts, Keyword.has_key?(@addresses, key), do: address(key, value)

      {repo, _} = MixTask.boot!(opts[:repo], nil, @usage)

      source = Keyword.take(opts, [:prefix])

      case Source.read_only(repo, fn -> steps(repo, addresses, opts[:drop], source) end) do
        {:ok, steps} ->
          body = MigrationFile.body(steps, :change, helpers: :native, source: source)

          igniter
          |> IgniterEcto.gen_migration(repo, igniter.args.positional.name, body: body)
          |> Igniter.add_notice("edit the to: values, then run `mix ecto.migrate`")

        {:error, reason} ->
          Igniter.add_issue(igniter, "Cannot read native policy (#{Store.error_text(reason)}).")
      end
    end

    defp steps(repo, addresses, drop?, source) do
      ordered =
        if drop?,
          do: Enum.flat_map(addresses, &(Runner.dependents(repo, &1, source) ++ [&1])),
          else: addresses

      steps =
        for address <- Enum.uniq(ordered) do
          before = Runner.fetch(repo, address, source)
          {address, [from: before, to: if(drop?, do: :absent, else: before)]}
        end

      if drop? && Enum.any?(steps, fn {_, opts} -> opts[:from] == :absent end),
        do: {:error, :missing_drop_target},
        else: {:ok, steps}
    end

    defp address(:role, name) when name != "", do: {:role, name}

    defp address(:table, value) do
      case Migration.parse_qualified(value) do
        {:ok, table} -> {:tracked_table, table}
        :error -> malformed!(:table)
      end
    end

    defp address(:permission, value) do
      with [role, raw, op] when role != "" <- String.split(value, ":", parts: 3),
           {:ok, table} <- Migration.parse_qualified(raw),
           operation when not is_nil(operation) <- Loader.operation(op) do
        {:permission, role, table, operation}
      else
        _ -> malformed!(:permission)
      end
    end

    defp address(:relationship, value) do
      with [raw, kind, name] when name != "" <- String.split(value, ":", parts: 3),
           {:ok, table} <- Migration.parse_qualified(raw),
           type when not is_nil(type) <- Loader.kind(kind) do
        {:relationship, table, type, name}
      else
        _ -> malformed!(:relationship)
      end
    end

    defp address(:function, value) do
      case Migration.parse_qualified(value) do
        {:ok, function} -> {:tracked_function, function}
        :error -> malformed!(:function)
      end
    end

    defp address(:function_permission, value) do
      with [raw, role] when role != "" <- String.split(value, ":", parts: 2),
           {:ok, function} <- Migration.parse_qualified(raw) do
        {:function_permission, function, role}
      else
        _ -> malformed!(:function_permission)
      end
    end

    defp address(flag, _), do: malformed!(flag)
    @spec malformed!(atom()) :: no_return()
    defp malformed!(flag), do: Mix.raise("invalid #{MixTask.flag(flag)}. #{@usage}")
  end
else
  defmodule Mix.Tasks.Authzura.Gen.NativeMigration do
    @shortdoc "Requires the optional Igniter dependency"
    @moduledoc "Generates native policy migrations. Add the optional Igniter dependency to use this task."
    use Mix.Task
    alias Authzura.MixTask

    @impl Mix.Task
    def run(_args), do: MixTask.igniter_missing!("authzura.gen.native_migration")
  end
end
