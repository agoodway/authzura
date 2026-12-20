defmodule Authzura.Compare do
  @moduledoc """
  Compares the permission rules of a Hasura metadata document with those in
  the native tables, and returns every difference.

  `run/2` loads both sources and compares what each one enforces: the system
  roles, the tracked tables and functions, the relationships, the execute
  grants and every field of every permission. An empty list of differences
  means that either source gives every role the same access, apart from what
  is not compared.

  ## What counts as equal

    * Roles compare by name. The Hasura roles are those a permission or an
      execute grant names, so a native role with no grant is a difference.
    * A session variable compares by its normalized name, so `x-hasura-org-id`
      and `x-authzura-org-id` are equal.
    * Columns, root fields and column mappings compare as sets. `[]` root
      fields (none) differ from no setting (all).
    * Filters, checks and presets must be the same tree. Two filters that
      select the same rows but are written differently are a difference.
    * Literals compare strictly, so `1` and `1.0` differ, which PostgreSQL
      stores differently in `jsonb`, and so do `0.0` and `-0.0`. Only a
      `Decimal` compares by value: `1.0e3` and `1000` are one number in a
      `numeric` column.

  ## What is never equal

  A permission, relationship or function that either source refuses to load is
  a `:denied` difference, also when both sides refuse it. So is an insert,
  update or delete permission the Hasura source reports as a warning, because
  that write is refused. `:accept_warnings` applies only to warnings that
  refuse nothing.

  ## What is not compared

    * Tenant roles, which the Hasura document cannot hold.
    * The other sources of a document that has more than one.
    * The instance's `:admin_role`. It bypasses permissions and needs none, but
      the native source gives it access only when a system role has its name.
    * The syntax of the filters callers send, as to `Authzura.all_input/4`:
      `_eq` with the Hasura source, `eq` with the native one.
  """

  import Authzura.Util, only: [is_plain_map: 1]

  alias Authzura.Adapters.Postgres
  alias Authzura.Adapters.Postgres.Introspection
  alias Authzura.{AST, FilterRules, Source, Store, Validator}
  alias Authzura.Compare.Difference
  alias Authzura.Model.{Diagnostic, Permission, Relationship, Snapshot}
  alias Authzura.Native.Policy
  alias Authzura.Sources.{Hasura, Native}
  alias Authzura.Sources.Hasura.{Catalog, MigrationRunner}
  alias Authzura.Sources.Native.Loader

  @permission_fields ~w(columns filter check presets limit allow_aggregations root_fields backend_only)a
  @relationship_fields ~w(kind target mapping)a

  @typedoc """
  The differences, the warnings `:accept_warnings` accepted, and how many
  roles, tables, functions and permissions the two sides hold together.
  """
  @type report :: %{
          differences: [Difference.t()],
          accepted_warnings: [Diagnostic.t()],
          counts: %{
            roles: non_neg_integer(),
            tables: non_neg_integer(),
            functions: non_neg_integer(),
            permissions: non_neg_integer()
          }
        }

  @doc """
  Loads the rules of both sources from `repo` and compares them.

  `repo` must hold `hdb_catalog`, the native tables and the data tables.
  Nothing is written. `{:error, reason}` means a side could not be loaded, so
  nothing was compared. The reason is `:native_schema_not_installed`, an
  `Authzura.Sources.Hasura.Catalog.Error`, or the bounded kind of any other
  error, such as `:insufficient_privilege`: never a statement, a parameter or a
  part of the document. A document with a number Elixir would round is refused
  as `:inexact_document`.

  Options:

    * `:prefix` - the schema of the native tables (default `"authzura"`)
    * `:source_name` - the Hasura source (default: the configured
      `config :authzura, metadata_source:`, else `"default"`)
    * `:accept_warnings` - the kinds of warnings, the `:detail` of a
      `:warning` difference, such as `:computed_fields`, or whole diagnostic
      reasons, such as `{:unsupported, :computed_fields}`.
      Their warnings are returned in `accepted_warnings` instead of as
      differences (default `[]`). It never accepts a denial
    * `:transaction` - `:own` (default) reads everything in one
      `REPEATABLE READ, READ ONLY` transaction. `:current` reads in the
      caller's transaction, so it sees what the caller has not committed; it
      raises `ArgumentError` when `repo` is not in a transaction, and the
      caller owns the rollback after an error. It keeps that transaction's
      isolation level: under `READ COMMITTED`, the PostgreSQL default, each
      statement also sees what others commit meanwhile, so the two sides can
      come from different moments. A caller that needs one consistent view
      uses `REPEATABLE READ` or locks writers out

  Any other option raises `ArgumentError`.
  """
  @spec run(module(), keyword()) ::
          {:ok, report()} | {:error, Catalog.Error.t() | Store.error_kind()}
  def run(repo, opts \\ []) when is_atom(repo) and is_list(opts) do
    opts =
      Keyword.validate!(opts, [
        :prefix,
        source_name: MigrationRunner.source_name(),
        accept_warnings: [],
        transaction: :own
      ])

    fn -> Source.in_transaction(opts[:transaction], repo, fn -> load(repo, opts) end) end
    |> Native.safe()
    |> bounded()
  end

  @doc false
  # An error reduced to a kind that holds no statement, parameter or rule value.
  @spec bounded(result | {:error, term()}) ::
          result | {:error, Catalog.Error.t() | Store.error_kind()}
        when result: {:ok, term()}
  def bounded({:error, %Catalog.Error{}} = refused), do: refused
  def bounded({:error, reason}), do: {:error, Store.error_kind(reason)}
  def bounded(read), do: read

  defp load(repo, opts) do
    with {:ok, _document, hasura, hasura_refs} <-
           Hasura.load_current_transaction(repo, opts[:source_name]),
         {:ok, native, native_refs} <- native(repo, opts),
         functions = Map.keys(hasura.functions) ++ Map.keys(native.functions),
         {:ok, existing} <- Introspection.functions(repo, functions) do
      {:ok,
       snapshots(hasura, native,
         accept_warnings: opts[:accept_warnings],
         declared: %{hasura: hasura_refs, native: native_refs},
         existing_functions: existing
       )}
    end
  end

  defp native(repo, opts) do
    source = [repo: repo] ++ Keyword.take(opts, [:prefix])
    cfg = Native.config(source)

    with {:ok, snapshot} <- Native.load_current_transaction(source) do
      refs = native_refs(cfg)
      {:ok, Validator.validate(snapshot, Postgres), refs}
    end
  end

  defp native_refs(cfg) do
    relationships =
      for [schema, table, name | _] <- Policy.relationships(cfg), do: {{schema, table}, name}

    %{tables: Loader.refs(cfg), relationships: relationships}
  end

  @doc false
  # Compares two validated snapshots. Options:
  #
  #   * `:accept_warnings` - as in `run/2`
  #   * `:declared` - `%{hasura: refs, native: refs}`, what each store declares,
  #     whether or not the database has it. Each `refs` may hold `:tables` and
  #     `:functions` (lists of `{schema, name}`) and `:relationships` (a list of
  #     `{table, name}`). What a snapshot holds always counts as declared, but
  #     a snapshot leaves out a table or relationship the database lacks, so
  #     without this option such an object is not reported
  #   * `:existing_functions` - the functions the database has. Without it no
  #     function is reported as missing
  @spec snapshots(Snapshot.t(), Snapshot.t(), keyword()) :: report()
  def snapshots(%Snapshot{} = hasura, %Snapshot{} = native, opts) do
    declared = Keyword.get(opts, :declared, %{})
    hasura = side(hasura, Map.get(declared, :hasura, %{}))
    native = side(native, Map.get(declared, :native, %{}))
    accept = Keyword.get(opts, :accept_warnings, [])

    {accepted, warnings} =
      Enum.split_with(
        tagged(hasura, native, :warnings),
        fn {_side, %Diagnostic{reason: reason}} ->
          reason in accept or Difference.reason_kind(reason) in accept
        end
      )

    %{
      differences:
        Enum.uniq(
          one_sided(hasura.roles, native.roles, &%Difference{kind: :role, role: &1}) ++
            objects(hasura, native, :tables, &%Difference{kind: :table, table: &1}) ++
            objects(hasura, native, :relationships, &relationship/1) ++
            shared(hasura.resolved.relationships, native.resolved.relationships, &fields/3) ++
            functions(hasura, native, Keyword.get(opts, :existing_functions)) ++
            one_sided(hasura.grants, native.grants, &grant/1) ++
            one_sided(keys(hasura.permissions), keys(native.permissions), &permission/1) ++
            shared(hasura.permissions, native.permissions, &permission_fields/3) ++
            reported(tagged(hasura, native, :denials), :denied) ++
            reported(warnings, :warning)
        ),
      accepted_warnings: Enum.map(accepted, &elem(&1, 1)),
      counts: %{
        roles: count(hasura.roles, native.roles),
        tables: count(hasura.declared.tables, native.declared.tables),
        functions: count(hasura.declared.functions, native.declared.functions),
        permissions: count(keys(hasura.permissions), keys(native.permissions))
      }
    }
  end

  @doc """
  One difference as a single line, with no filter, literal or session value.

      iex> Authzura.Compare.line(%Authzura.Compare.Difference{
      ...>   kind: :permission,
      ...>   side: :both,
      ...>   role: "reader",
      ...>   table: {"public", "posts"},
      ...>   operation: :select,
      ...>   field: :filter
      ...> })
      "permission public.posts select reader filter: differs"
  """
  @spec line(Difference.t()) :: String.t()
  defdelegate line(difference), to: Difference

  # One side of the comparison: what the store declares, what the database
  # resolved of it, and the rules, all under role names.

  defp side(%Snapshot{tables: tables} = snapshot, declared) do
    permissions =
      Map.new(snapshot.permissions, fn {{role, table, operation}, permission} ->
        {{Snapshot.role_name(snapshot, role), table, operation}, permission}
      end)

    relationships =
      for {ref, table} <- tables,
          {name, rel} <- table.relationships,
          into: %{},
          do: {{ref, name}, rel}

    resolved = %{tables: tables, relationships: relationships, functions: snapshot.functions}
    {denials, warnings} = findings(snapshot, permissions)

    %{
      roles: Snapshot.role_names(snapshot),
      resolved: resolved,
      declared:
        Map.new(resolved, fn {kind, found} ->
          {kind, declared |> Map.get(kind, []) |> MapSet.new() |> MapSet.union(keys(found))}
        end),
      grants: Snapshot.grants(snapshot),
      permissions: permissions,
      denials: denials,
      warnings: warnings
    }
  end

  # What the side refuses, then what it only warns about. A denied permission
  # lists its diagnostics, which the snapshot repeats, and one without any is
  # still a denial.
  defp findings(%Snapshot{} = snapshot, permissions) do
    denied =
      for {{role, table, operation}, %Permission{status: {:denied, diagnostics}}} <-
            Enum.sort_by(permissions, &elem(&1, 0)),
          diagnostic <- bare(diagnostics),
          do: %{diagnostic | role: role, table: table, operation: operation}

    listed = MapSet.new(denied)

    {denials, warnings} =
      snapshot
      |> Snapshot.named_diagnostics()
      |> Enum.reject(&MapSet.member?(listed, &1))
      |> Enum.split_with(&denial?/1)

    {denied ++ denials, warnings}
  end

  defp bare([]), do: [%Diagnostic{severity: :deny, reason: nil}]
  defp bare(diagnostics), do: diagnostics

  # Sources record a problem in a write permission as a warning, although it
  # refuses that write.
  defp denial?(%Diagnostic{severity: :deny}), do: true
  defp denial?(%Diagnostic{operation: operation}), do: operation in [:insert, :update, :delete]

  # Set comparison.

  defp keys(map), do: map |> Map.keys() |> MapSet.new()
  defp count(hasura, native), do: hasura |> MapSet.union(native) |> MapSet.size()

  # The difference `build` gives each item only one side holds.
  defp one_sided(hasura, native, build) do
    for {side, held, other} <- [{:hasura, hasura, native}, {:native, native, hasura}],
        item <- held |> MapSet.difference(other) |> Enum.sort(),
        do: %{build.(item) | side: side}
  end

  # The differences `compare` finds in each entry both maps hold.
  defp shared(hasura, native, compare) do
    for {key, left} <- Enum.sort_by(hasura, &elem(&1, 0)),
        {:ok, right} <- [Map.fetch(native, key)],
        difference <- compare.(key, left, right),
        do: difference
  end

  # Objects one store declares; then, of those both declare, the ones only
  # one side resolved and the ones the database lacks.
  defp objects(hasura, native, kind, build) do
    both = MapSet.intersection(hasura.declared[kind], native.declared[kind])
    left = MapSet.intersection(both, keys(hasura.resolved[kind]))
    right = MapSet.intersection(both, keys(native.resolved[kind]))

    one_sided(hasura.declared[kind], native.declared[kind], build) ++
      one_sided(left, right, build) ++
      missing(both, MapSet.union(left, right), build)
  end

  defp functions(%{declared: %{functions: hasura}}, %{declared: %{functions: native}}, existing) do
    build = &%Difference{kind: :function, function: &1}
    both = MapSet.intersection(hasura, native)
    one_sided(hasura, native, build) ++ missing(both, existing || both, build)
  end

  defp missing(declared, found, build) do
    for item <- declared |> MapSet.difference(found) |> Enum.sort(),
        do: %{build.(item) | side: :both, detail: :missing}
  end

  # Addresses.

  defp relationship({table, name}),
    do: %Difference{kind: :relationship, table: table, relationship: name}

  defp grant({function, role}),
    do: %Difference{kind: :function_grant, function: function, role: role}

  defp permission({role, table, operation}),
    do: %Difference{kind: :permission, role: role, table: table, operation: operation}

  # Fields.

  defp fields(key, %Relationship{} = hasura, %Relationship{} = native),
    do: changed(relationship(key), @relationship_fields, hasura, native)

  # A denied permission grants nothing and has no fields to compare; the
  # denial is a difference of its own.
  defp permission_fields(
         key,
         %Permission{status: :ok} = hasura,
         %Permission{status: :ok} = native
       ),
       do: changed(permission(key), @permission_fields, hasura, native)

  defp permission_fields(_key, _hasura, _native), do: []

  defp changed(address, fields, hasura, native) do
    for field <- fields,
        not same_field?(field, Map.fetch!(hasura, field), Map.fetch!(native, field)),
        do: %{address | side: :both, field: field, detail: detail(field, hasura, native)}
  end

  defp detail(:columns, %{columns: hasura}, %{columns: native}) do
    {hasura, native} = {value(:columns, hasura), value(:columns, native)}
    %{only_hasura: hasura -- native, only_native: native -- hasura}
  end

  defp detail(_field, _hasura, _native), do: nil

  @doc false
  # Whether two values of a field mean the same.
  @spec same_field?(Difference.field(), term(), term()) :: boolean()
  def same_field?(field, left, right), do: value(field, left) === value(field, right)

  # A field's value with the spellings that mean the same made equal.
  defp value(field, names) when field in [:columns, :root_fields, :mapping] and is_list(names),
    do: names |> Enum.uniq() |> Enum.sort()

  defp value(field, ast) when field in [:filter, :check] and not is_nil(ast),
    do: AST.map_operands(ast, &operand/1)

  defp value(:presets, presets),
    do: Map.new(presets, fn {column, value} -> {column, operand(value)} end)

  defp value(_field, value), do: value

  defp operand({:session, name}), do: {:session, FilterRules.session_name(name)}
  defp operand({:literal, value}), do: {:literal, literal(value)}

  # One numeric value has several Decimal forms: `jsonb` stores 1.0e3 as 1000.
  # Normalizing rounds to the precision of the process' Decimal context, so a
  # number it would change keeps its own form.
  defp literal(%Decimal{} = number) do
    normal = Decimal.normalize(number)
    if Decimal.equal?(normal, number), do: normal, else: number
  end

  defp literal(values) when is_list(values), do: Enum.map(values, &literal/1)

  defp literal(value) when is_plain_map(value),
    do: Map.new(value, fn {key, item} -> {key, literal(item)} end)

  defp literal(value), do: value

  # Diagnostics.

  defp tagged(hasura, native, key),
    do: Enum.map(hasura[key], &{:hasura, &1}) ++ Enum.map(native[key], &{:native, &1})

  defp reported(findings, kind),
    do:
      for({side, diagnostic} <- findings, do: Difference.from_diagnostic(diagnostic, kind, side))
end
