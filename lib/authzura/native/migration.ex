defmodule Authzura.Native.Migration do
  @moduledoc """
  Reversible system policy changes for an Ecto migration.

  Use alongside `Ecto.Migration`. Each step states the current stored value
  in `:from` and its replacement in `:to`. Use `:absent` for a missing row.
  Values are string-keyed maps with address fields omitted. Include the
  role UUID under `"id"` so a rollback can restore the same identity.

  A table or function is `"schema.name"` or `{schema, name}`. Use the tuple
  form when either part contains a dot. All changes run in the migration
  transaction. A mismatch, a forbidden cascade or a validation error raises
  `Authzura.Migration.Error` and rolls back the transaction.
  """

  alias Authzura.{Compare, Migration, Store}
  alias Authzura.Migration.Error
  alias Authzura.Native.Migration.Runner
  alias Authzura.Sources.Hasura.MigrationRunner
  alias Ecto.Migration, as: EctoMigration

  @doc "Imports the native policy helpers into a migration."
  defmacro __using__(opts) do
    unless opts == [],
      do:
        raise(
          ArgumentError,
          "pass :prefix to transition or replace helpers, not use"
        )

    quote do
      import Authzura.Native.Migration,
        only: [
          replace_role: 2,
          replace_permission: 4,
          replace_relationship: 4,
          replace_tracked_table: 2,
          replace_tracked_function: 2,
          replace_function_permission: 3,
          transition: 1,
          transition: 2,
          check_hasura_equivalence: 0,
          check_hasura_equivalence: 1
        ]
    end
  end

  @doc "Replaces the system role identified by its name."
  @spec replace_role(String.t(), keyword()) :: :ok
  def replace_role(name, opts), do: replace({:role, name}, opts)

  @doc "Replaces a system role's permission for a table operation."
  @spec replace_permission(String.t(), Migration.qualified(), atom(), keyword()) :: :ok
  def replace_permission(role, table, op, opts),
    do: replace({:permission, role, table, op}, opts)

  @doc "Replaces an object or array relationship on a tracked table."
  @spec replace_relationship(Migration.qualified(), :object | :array, String.t(), keyword()) ::
          :ok
  def replace_relationship(table, kind, name, opts),
    do: replace({:relationship, table, kind, name}, opts)

  @doc "Tracks or untracks a table. A tracked table has value `%{}`."
  @spec replace_tracked_table(Migration.qualified(), keyword()) :: :ok
  def replace_tracked_table(table, opts), do: replace({:tracked_table, table}, opts)

  @doc "Tracks or untracks a function. A tracked function has value `%{}`."
  @spec replace_tracked_function(Migration.qualified(), keyword()) :: :ok
  def replace_tracked_function(function, opts),
    do: replace({:tracked_function, function}, opts)

  @doc "Replaces a system role's function grant. A grant has value `%{}`."
  @spec replace_function_permission(Migration.qualified(), String.t(), keyword()) :: :ok
  def replace_function_permission(function, role, opts),
    do: replace({:function_permission, function, role}, opts)

  defp replace(address, opts) do
    {source, step} = Keyword.split(opts, [:prefix])
    transition([{address, step}], source)
  end

  @doc """
  Checks all steps before applying them, then validates the resulting policy
  once. Pass `:prefix` to target a custom native schema, as for the replace helpers.
  Rollback reverses the steps and swaps their checked and target values.

  A step is `{address, from: value, to: value}`. Supported addresses are
  `{:role, name}`, `{:permission, role, table, operation}`,
  `{:relationship, table, kind, name}`, `{:tracked_table, table}`,
  `{:tracked_function, function}` and `{:function_permission, function, role}`.
  """
  @spec transition([{tuple(), keyword()}]) :: :ok
  @spec transition([{tuple(), keyword()}], keyword()) :: :ok
  def transition(steps, opts \\ []) when is_list(steps) do
    resolved = Enum.map(steps, &resolve/1)

    EctoMigration.execute(
      fn -> Runner.run(EctoMigration.repo(), resolved, :up, opts) end,
      fn -> Runner.run(EctoMigration.repo(), resolved, :down, opts) end
    )
  end

  @max_lines 20

  @doc """
  Queues a check that the Hasura rules and the native rules are equivalent.

  Place it after the steps that change rules. On `up` it runs
  `Authzura.Compare.run/2` inside the migration's transaction, so it sees the
  rows the earlier steps wrote and not yet committed. When the rules differ,
  or either side cannot be loaded, it raises `Authzura.Migration.Error` with
  kind `:not_equivalent`, which rolls the migration back. The message holds
  the number of differences and the first #{@max_lines} as
  `Authzura.Compare.line/1`, never a rule value. A migration that runs
  outside a transaction (`@disable_ddl_transaction true`) raises kind
  `:no_transaction` when the check is queued, before any queued command runs.

  Options: `:prefix`, `:source_name` and `:accept_warnings`, as for
  `Authzura.Compare.run/2`. Any other option raises `ArgumentError`.

  What the check does not cover:

    * A change another writer commits to the Hasura metadata after the check
      is not seen. Stop other metadata writers, such as the Hasura console,
      until the migration has committed.
    * Only the named source is compared; rules in another source of the
      document are not seen.
    * Both stores must be in the migration's repo.
    * The check runs again whenever migrations replay, including on an empty
      database, so the Hasura metadata must hold matching rules at that point.
    * In `change/0` rollback does nothing. Called from `down/0` it compares.
  """
  @spec check_hasura_equivalence() :: :ok
  @spec check_hasura_equivalence(keyword()) :: :ok
  def check_hasura_equivalence(opts \\ []) do
    opts = Keyword.validate!(opts, [:prefix, :source_name, accept_warnings: []])
    MigrationRunner.in_transaction!(EctoMigration.repo())

    EctoMigration.execute(
      fn -> assert_equivalent(EctoMigration.repo(), opts) end,
      fn -> :ok end
    )
  end

  defp assert_equivalent(repo, opts) do
    case Compare.run(repo, [transaction: :current] ++ opts) do
      {:ok, %{differences: []}} -> :ok
      {:ok, %{differences: differences}} -> refuse(summary(differences))
      {:error, reason} -> refuse("comparison failed: " <> Store.error_text(reason))
    end
  end

  defp summary(differences) do
    lines = differences |> Enum.take(@max_lines) |> Enum.map(&Compare.line/1)
    count = length(differences)
    noun = if count == 1, do: "difference", else: "differences"
    Enum.join(["#{count} #{noun}, showing #{length(lines)}:" | lines], "\n")
  end

  defp refuse(message) do
    raise Error,
      kind: :not_equivalent,
      message: "native migration refused (not_equivalent): " <> message
  end

  defp resolve({{:permission, role, table, op}, opts}),
    do: {{:permission, role, qualified(table), op}, opts}

  defp resolve({{kind, ref}, opts}) when kind in [:tracked_table, :tracked_function],
    do: {{kind, qualified(ref)}, opts}

  defp resolve({{:function_permission, ref, role}, opts}),
    do: {{:function_permission, qualified(ref), role}, opts}

  defp resolve({{:relationship, table, kind, name}, opts}),
    do: {{:relationship, qualified(table), kind, name}, opts}

  defp resolve(step), do: step

  defp qualified(name) when is_binary(name) do
    case Migration.parse_qualified(name) do
      {:ok, ref} -> ref
      :error -> raise ArgumentError, "expected schema.name or a {schema, name} tuple"
    end
  end

  defp qualified(ref), do: ref
end
