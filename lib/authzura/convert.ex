defmodule Authzura.Convert do
  @moduledoc false
  # Turns the permission rules of a Hasura metadata document into the steps of
  # one `Authzura.Native.Migration.transition/2` that creates the same rules in
  # the native tables. `mix authzura.native.convert` writes them to a migration
  # and documents what is refused and left out.

  alias Authzura.Adapters.Postgres
  alias Authzura.Adapters.Postgres.Introspection
  alias Authzura.{Compare, Source}
  alias Authzura.Compare.Difference
  alias Authzura.Model.{Diagnostic, Permission, Snapshot, Table}
  alias Authzura.Native.Policy.Rows
  alias Authzura.Sources.Hasura
  alias Authzura.Sources.Hasura.Catalog.Reader
  alias Authzura.Sources.Hasura.{Metadata, MigrationRunner}
  alias Authzura.Sources.Hasura.Normalize.Sections
  alias Authzura.Sources.Native
  alias Authzura.Sources.Native.{Filter, Loader}
  alias Ecto.UUID

  # Every role id is derived from it, so it never changes.
  @namespace "6f1d3c5e-8a47-5b0c-9e2f-4d7a1c3b5e90"

  # The names and limits the native tables take.
  @role_name ~r/\A[a-z][a-z0-9_]*\z/
  @max_limit 2_147_483_647

  @inherited [{:unsupported, :inherited_role}, :invalid_inherited_role]

  @typedoc """
  A rule that cannot be converted: what `Authzura.Compare` finds in the Hasura
  rules alone, or a rule the native tables do not take. `table` is the address
  of a table, or of the function of an inherited role's finding.
  """
  @type refusal ::
          Difference.t()
          | %{
              reason: :inherited_roles | :insert_columns | :role_name | :unencodable,
              role: String.t() | nil,
              table: Table.table_ref() | nil,
              operation: Permission.operation() | nil
            }

  @doc """
  The id of the system role `name`: the version 5 UUID of the name, so every
  database that runs the migration has the same id.
  """
  @spec role_id(String.t()) :: String.t()
  def role_id(name) when is_binary(name) do
    <<head::48, _::4, middle::12, _::2, tail::62, _::binary>> =
      :crypto.hash(:sha, UUID.dump!(@namespace) <> name)

    UUID.load!(<<head::48, 5::4, middle::12, 2::2, tail::62>>)
  end

  @doc """
  Reads the metadata stored in `repo` and returns the steps that create its
  rules, the name of the source read, the settings left out, the parts of the
  document not read and the number of steps of each kind.

  `repo` must hold `hdb_catalog` and the data tables. Everything is read in
  one `REPEATABLE READ, READ ONLY` transaction and nothing is written. Every
  step is `from: :absent`, and the same rules always give the same steps:
  roles, tracked tables, tracked functions, relationships, permissions, then
  function grants, each in address order.

  `{:error, {:refused, refusals}}` lists every rule that cannot be converted,
  and `{:error, {:several_sources, names}}` the sources of a document that holds
  more than one when none is named. Any other error is that of
  `Authzura.Compare.run/2`, and so are the options `:source_name` and
  `:accept_warnings`. No error holds a value of a rule.
  """
  @spec steps(module(), keyword()) ::
          {:ok,
           %{
             steps: [{tuple(), keyword()}],
             source: String.t(),
             ignored: [Metadata.ignored()],
             unread: [String.t()],
             counts: map()
           }}
          | {:error, {:refused, [refusal()]} | {:several_sources, [String.t()]}}
          | {:error, term()}
  def steps(repo, opts) when is_atom(repo) and is_list(opts) do
    opts = Keyword.validate!(opts, [:source_name, accept_warnings: []])

    with {:ok, %{source: name} = loaded} <- read(repo, opts[:source_name]),
         [] <- refusals(loaded, opts[:accept_warnings]) do
      groups = groups(loaded)

      {:ok,
       %{
         steps: Enum.flat_map(groups, &elem(&1, 1)),
         source: name,
         ignored: Metadata.ignored(loaded.document, name),
         unread: Sections.unread(loaded.document, name),
         counts: Map.new(groups, fn {kind, steps} -> {kind, length(steps)} end)
       }}
    else
      {:error, _kind} = error -> error
      {:ok, several_sources} -> {:error, several_sources}
      refusals -> {:error, {:refused, refusals}}
    end
  end

  # Reading.

  defp read(repo, name) do
    fn -> Source.read_only(repo, fn -> load(repo, name) end) end
    |> Native.safe()
    |> Compare.bounded()
  end

  # The source to read, or every source of a document that holds several.
  defp load(repo, nil) do
    case Reader.metadata(repo) do
      {:ok, {%{"sources" => [_, _ | _] = sources}, _version}} ->
        {:ok, {:several_sources, Enum.with_index(sources, &Sections.source_label/2)}}

      {:ok, _single} ->
        load(repo, MigrationRunner.source_name())

      {:error, _reason} = error ->
        error
    end
  end

  # The values of the permissions are those the native loader reads once they are
  # stored: `jsonb` may rewrite a number, and a rollback compares a step with the
  # stored row.
  defp load(repo, name) do
    with {:ok, document, snapshot, declared} <- Hasura.load_current_transaction(repo, name),
         {:ok, existing} <- Introspection.functions(repo, Map.keys(snapshot.functions)),
         {keys, values} = snapshot |> encoded() |> Enum.unzip(),
         {:ok, json} <- Rows.as_jsonb(repo, values) do
      {:ok,
       %{
         source: name,
         document: document,
         inserts: Metadata.inserts_without_columns(document, name),
         snapshot: snapshot,
         declared: declared,
         existing_functions: existing,
         permissions:
           Enum.filter(Enum.zip(keys, Loader.decode(json)), fn {key, value} ->
             same?(snapshot.permissions[key], value, snapshot.tables)
           end)
       }}
    end
  end

  # Permissions.

  defp enforced(%Snapshot{permissions: permissions}),
    do: for({_key, %Permission{status: :ok}} = entry <- permissions, do: entry)

  # The native value of each permission that has one, under its key.
  defp encoded(snapshot) do
    for {key, permission} <- enforced(snapshot), {:ok, value} <- [encode(permission)] do
      {key, value}
    end
  end

  defp encode(%Permission{limit: limit}) when is_integer(limit) and limit > @max_limit,
    do: {:error, :unencodable}

  defp encode(%Permission{} = permission) do
    with {:ok, filter} <- encode_predicate(permission.filter),
         {:ok, check} <- encode_predicate(permission.check),
         {:ok, presets} <- Filter.encode_presets(permission.presets) do
      {:ok,
       %{
         "columns" => Enum.sort(permission.columns),
         "filter" => filter,
         "check" => check,
         "presets" => presets,
         "row_limit" => permission.limit,
         "allow_aggregations" => permission.allow_aggregations,
         "root_fields" => root_fields(permission.root_fields),
         "backend_only" => permission.backend_only
       }}
    end
  end

  defp encode_predicate(nil), do: {:ok, nil}
  defp encode_predicate(ast), do: Filter.encode(ast)

  defp root_fields(:all), do: nil
  defp root_fields(fields), do: Enum.map(fields, &Atom.to_string/1)

  # Whether the stored value parses back to the rule it was written from.
  defp same?(%Permission{table: ref} = permission, value, tables) do
    ctx = %{table: Map.fetch!(tables, ref), tables: tables, adapter: Postgres}

    with {:ok, filter} <- parse_predicate(value["filter"], ctx),
         {:ok, check} <- parse_predicate(value["check"], ctx),
         {:ok, presets} <- parse_presets(value["presets"], ctx) do
      Enum.all?([filter: filter, check: check, presets: presets], fn {field, read_back} ->
        Compare.same_field?(field, read_back, Map.fetch!(permission, field))
      end)
    else
      {:error, _errors} -> false
    end
  end

  defp parse_predicate(nil, _ctx), do: {:ok, nil}
  defp parse_predicate(document, ctx), do: Filter.parse(document, :system, ctx)

  defp parse_presets(nil, _ctx), do: {:ok, %{}}
  defp parse_presets(document, ctx), do: Filter.parse_presets(document, ctx)

  # Refusals.

  defp refusals(%{snapshot: snapshot, permissions: converted} = loaded, accept) do
    {inherited, diagnostics} = Enum.split_with(snapshot.diagnostics, &(&1.reason in @inherited))
    kept = MapSet.new(converted, &elem(&1, 0))

    inherited = Enum.map(inherited, &inherited/1)
    found = findings(%{loaded | snapshot: %{snapshot | diagnostics: diagnostics}}, accept)

    inserts =
      for {role, table} <- Enum.sort(loaded.inserts),
          do: refusal(:insert_columns, role, table, :insert)

    names =
      for name <- Enum.sort(Snapshot.role_names(snapshot)),
          not Regex.match?(@role_name, name),
          do: refusal(:role_name, name)

    unencodable =
      for {{role, table, operation} = key, _permission} <- Enum.sort(enforced(snapshot)),
          key not in kept,
          do: refusal(:unencodable, role, table, operation)

    Enum.uniq(inherited ++ found ++ inserts ++ names ++ unencodable)
  end

  # Compared with itself, a snapshot differs only in what it refuses, warns
  # about or declares and the database lacks. The other side repeats each
  # finding, and a refused relationship is missing too.
  defp findings(%{snapshot: snapshot, declared: declared} = loaded, accept) do
    %{differences: differences} =
      Compare.snapshots(snapshot, snapshot,
        accept_warnings: accept,
        declared: %{hasura: declared, native: declared},
        existing_functions: loaded.existing_functions
      )

    denied =
      for %{kind: :denied, relationship: name} = found <- differences, do: {found.table, name}

    Enum.reject(differences, fn found ->
      found.side == :native or
        (found.kind == :relationship and {found.table, found.relationship} in denied)
    end)
  end

  defp inherited(%Diagnostic{role: role, function: function}),
    do: refusal(:inherited_roles, role, function)

  defp refusal(reason, role, table \\ nil, operation \\ nil),
    do: %{reason: reason, role: role, table: table, operation: operation}

  # Steps.

  defp groups(%{snapshot: snapshot, permissions: permissions}) do
    [
      roles:
        for(name <- Snapshot.role_names(snapshot), do: {{:role, name}, %{"id" => role_id(name)}}),
      tables: for(ref <- Map.keys(snapshot.tables), do: {{:tracked_table, ref}, %{}}),
      functions: for(ref <- Map.keys(snapshot.functions), do: {{:tracked_function, ref}, %{}}),
      relationships: relationships(snapshot),
      permissions:
        for(
          {{role, table, operation}, value} <- permissions,
          do: {{:permission, role, table, operation}, value}
        ),
      function_grants:
        for(
          {ref, role} <- Snapshot.grants(snapshot),
          do: {{:function_permission, ref, role}, %{}}
        )
    ]
    |> Enum.map(fn {kind, created} -> {kind, created |> Enum.sort() |> Enum.map(&create/1)} end)
  end

  defp create({address, value}), do: {address, from: :absent, to: value}

  defp relationships(%Snapshot{tables: tables}) do
    for {ref, table} <- tables, {name, rel} <- table.relationships do
      {schema, target} = rel.target
      {local, remote} = Enum.unzip(rel.mapping)

      {{:relationship, ref, rel.kind, name},
       %{
         "target_schema" => schema,
         "target_table" => target,
         "local_columns" => local,
         "remote_columns" => remote
       }}
    end
  end
end
