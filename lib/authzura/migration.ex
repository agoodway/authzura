defmodule Authzura.Migration do
  @moduledoc """
  Ecto migration helpers that edit the Hasura v2 metadata stored in
  `hdb_catalog.hdb_metadata`, with exact rollback.

      defmodule MyApp.Repo.Migrations.GrantArticles do
        use Ecto.Migration
        use Authzura.Migration

        def change do
          replace_permission("public.articles", :select, "user",
            from: :absent,
            to: %{"permission" => %{"columns" => ["id", "title"], "filter" => %{}}}
          )
        end
      end

  Each helper is one step of `transition/1`. A step names one object by
  address and states the value it holds before (`from:`) and after (`to:`).
  `:absent` means no object, so `from: :absent` creates and `to: :absent`
  drops. Values are the stored form at the address:

    * source: the source entry without `name`, `tables` and `functions`
    * table: the table entry without `table`, permissions and relationships
    * permission: the `<op>_permissions` entry without `role`
    * relationship: the `<kind>_relationships` entry without `name`
    * function: the function entry without `function` and `permissions`
    * function permission: the `permissions` entry without `role`

  A table or function is `"schema.name"` or `{schema, name}`; a name that
  holds a dot needs the tuple form, and a string without exactly one dot
  raises `ArgumentError` when the helper is called.

  On up, every `from` must equal the stored value (compared in normalized
  form), every `to` is applied and stored in normalized form, and the whole
  document is validated against the database on the migration's own
  connection, so a table created earlier in the same migration is visible.
  Down checks `to`, restores `from` exactly as written and validates again.
  Objects no step names are written back exactly as stored. Any refusal
  raises `Authzura.Migration.Error` and the migration rolls back.

  Each helper returns what `Ecto.Migration.execute/2` returns, so it works in
  `change/0`, and Ecto reverses the order of commands on rollback. Validation
  warnings are logged with `Logger`, like Ecto's own migration output.

  Limits:

    * the migration must run in a transaction; `@disable_ddl_transaction`
      is refused when a helper is called, before any earlier command of the
      migration runs;
    * the metadata repo and the data repo are the migration's repo;
    * steps address one source, `config :authzura, metadata_source:`
      (default `"default"`), and no other source may hold tables or
      functions;
    * a step never cascades: dropping an object that has dependents, or
      creating one under a missing parent, refuses, so a transition lists
      every dependent object itself;
    * only the baseline creates a source, and nothing drops one, so
      `replace_source/2` needs a value on both sides.
  """

  alias Authzura.Sources.Hasura.MigrationRunner

  @baseline_options NimbleOptions.new!(
                      create: [
                        type: :boolean,
                        default: true,
                        doc: "Whether the baseline may write metadata and create the catalog."
                      ]
                    )

  @typedoc "A table or function: `\"schema.name\"` or `{schema, name}`."
  @type qualified :: String.t() | {String.t(), String.t()}

  @typedoc "A stored value, or `:absent` for no object."
  @type value :: map() | :absent

  @doc "Imports the helpers into an `Ecto.Migration`."
  defmacro __using__(_opts) do
    quote do
      import Authzura.Migration,
        only: [
          transition: 1,
          baseline: 1,
          baseline: 2,
          replace_source: 2,
          replace_table: 2,
          replace_permission: 4,
          replace_relationship: 4,
          replace_function: 2,
          replace_function_permission: 3
        ]
    end
  end

  @doc """
  Checks, applies, validates and writes `steps` as one unit.

  A step is `{address, from: value, to: value}`, with `at: index` on a
  function permission. An address is one of:

      {:source, source}
      {:table, source, table}
      {:permission, source, table, :select | :insert | :update | :delete, role}
      {:relationship, source, table, :object | :array, name}
      {:function, source, function}
      {:function_permission, source, function, role}

  Down applies the steps in reverse order with `from` and `to` swapped.
  """
  @spec transition([{tuple(), keyword()}]) :: :ok
  def transition(steps) when is_list(steps), do: transition(steps, MigrationRunner.source_name())

  defp transition(steps, source) do
    steps = Enum.map(steps, &resolve_step/1)
    MigrationRunner.in_transaction!(Ecto.Migration.repo())

    Ecto.Migration.execute(
      fn -> MigrationRunner.run(Ecto.Migration.repo(), steps, :up, source) end,
      fn -> MigrationRunner.run(Ecto.Migration.repo(), steps, :down, source) end
    )
  end

  @doc """
  The baseline: creation steps (`from: :absent`, from the converter) replayed
  literally onto an empty document, and never normalized again.

    * Up on a database whose stored metadata already equals the result writes
      nothing and logs "metadata already matches the baseline".
    * Up on a database with no metadata row, no `hdb_catalog`, or an
      `hdb_catalog` schema that holds none of the catalog's objects,
      validates the result, bootstraps the catalog if needed and writes.
    * Up on the row Hasura seeds when it boots on an empty database does the
      same: a row with no tables, functions or other sections, whose every
      source is the baseline's source of the same name or Hasura's default
      `default` source.
    * Up on any other stored metadata raises `Authzura.Migration.Error`
      naming the first differing address, never a value.
    * Up on a catalog that cannot be read raises one of kind `:catalog`: a
      partial catalog, another `hdb_version`, more than one metadata row, or
      a row whose id is not 1.
    * Down raises `Ecto.MigrationError`.

  With `create: false`, stored metadata equal to the result is the only state
  up accepts, and it logs the same line. No stored metadata raises an error of
  kind `:missing_parent`, and any other stored metadata, the row Hasura seeds
  included, one of kind `:mismatch`. The baseline reads the row under an
  `EXCLUSIVE` lock on `hdb_catalog.hdb_metadata`, held to the end of the
  migration's transaction, so a writer waits for the commit (up to the
  `lock_timeout`) and no row changes or appears between the comparison and the
  recorded version. Plain reads are not blocked.

  ## Options

  #{NimbleOptions.docs(@baseline_options)}
  """
  @spec baseline([{tuple(), keyword()}]) :: :ok
  @spec baseline([{tuple(), keyword()}], keyword()) :: :ok
  def baseline(steps, opts \\ []) when is_list(steps) do
    opts = NimbleOptions.validate!(opts, @baseline_options)
    steps = Enum.map(steps, &resolve_step/1)
    MigrationRunner.in_transaction!(Ecto.Migration.repo())
    source = MigrationRunner.source_name()

    Ecto.Migration.execute(
      fn -> MigrationRunner.run_baseline(Ecto.Migration.repo(), steps, source, opts) end,
      fn -> raise Ecto.MigrationError, "the Authzura metadata baseline cannot be rolled back" end
    )
  end

  @doc """
  Replaces the source `name`'s own value. Both `from:` and `to:` must be
  values: only the baseline creates a source, and nothing drops one.
  """
  @spec replace_source(String.t(), keyword()) :: :ok
  def replace_source(name, opts) when is_binary(name) do
    Enum.each([:from, :to], &source_value!(opts, &1))
    transition([{{:source, name}, Keyword.take(opts, [:from, :to])}])
  end

  defp source_value!(opts, key) do
    case Keyword.fetch!(opts, key) do
      :absent -> raise ArgumentError, "replace_source needs a value for #{key}:, not :absent"
      _value -> :ok
    end
  end

  @doc "Replaces a table's own value. Options: `from:`, `to:`, `source:`."
  @spec replace_table(qualified(), keyword()) :: :ok
  def replace_table(table, opts),
    do: step(opts, [:from, :to], &{:table, &1, qualified(table)})

  @doc """
  Replaces the `op` permission of `role` on `table`. `op` is `:select`,
  `:insert`, `:update` or `:delete`. Options: `from:`, `to:`, `source:`.
  """
  @spec replace_permission(qualified(), atom(), String.t(), keyword()) :: :ok
  def replace_permission(table, op, role, opts),
    do: step(opts, [:from, :to], &{:permission, &1, qualified(table), op, role})

  @doc """
  Replaces the `kind` (`:object` or `:array`) relationship `name` on
  `table`. Options: `from:`, `to:`, `source:`.
  """
  @spec replace_relationship(qualified(), atom(), String.t(), keyword()) :: :ok
  def replace_relationship(table, kind, name, opts),
    do: step(opts, [:from, :to], &{:relationship, &1, qualified(table), kind, name})

  @doc "Replaces a function's own value. Options: `from:`, `to:`, `source:`."
  @spec replace_function(qualified(), keyword()) :: :ok
  def replace_function(function, opts),
    do: step(opts, [:from, :to], &{:function, &1, qualified(function)})

  @doc """
  Replaces the execute permission of `role` on `function`. Options: `from:`,
  `to:`, `source:` and `at:`. Function permissions keep their order, so
  `at:` is the index a created or restored entry goes to, and a step that
  drops an entry (on up, or on down for a create) needs `at:` equal to its
  current index.
  """
  @spec replace_function_permission(qualified(), String.t(), keyword()) :: :ok
  def replace_function_permission(function, role, opts),
    do: step(opts, [:from, :to, :at], &{:function_permission, &1, qualified(function), role})

  # One step whose address `address` builds from its source: `source:` or the
  # configured source, which is read once and is also the source validated.
  defp step(opts, keys, address) do
    configured = MigrationRunner.source_name()
    step = {address.(Keyword.get(opts, :source, configured)), Keyword.take(opts, keys)}
    transition([step], configured)
  end

  defp resolve_step({address, opts}), do: {resolve(address), opts}
  # A malformed step is left for `Transition` to refuse as `:invalid_step`.
  defp resolve_step(step), do: step

  # Every address but a source's holds its table or function third.
  defp resolve(address) when is_tuple(address) and tuple_size(address) >= 3,
    do: put_elem(address, 2, qualified(elem(address, 2)))

  defp resolve(address), do: address

  @doc false
  # `{schema, name}` for `"schema.name"`, `:error` for a string without
  # exactly one dot or with an empty part.
  @spec parse_qualified(String.t()) :: {:ok, {String.t(), String.t()}} | :error
  def parse_qualified(name) when is_binary(name) do
    case String.split(name, ".") do
      [schema, table] when schema != "" and table != "" -> {:ok, {schema, table}}
      _parts -> :error
    end
  end

  defp qualified(name) when is_binary(name) do
    case parse_qualified(name) do
      {:ok, qualified} ->
        qualified

      :error ->
        raise ArgumentError,
              "#{inspect(name)} is not \"schema.name\"; write {schema, name} for a name with a dot"
    end
  end

  defp qualified(name), do: name
end
