defmodule Authzura.Native.Migration.Runner do
  @moduledoc false

  alias Authzura.Adapters.Postgres
  alias Authzura.DiagnosticFormat
  alias Authzura.Migration.{Error, Steps}
  alias Authzura.Model.Snapshot
  alias Authzura.Native.Policy
  alias Authzura.Native.Policy.Rows
  alias Authzura.Source
  alias Authzura.Sources.Native
  alias Authzura.Sources.Native.Loader
  alias Authzura.Store
  alias Authzura.Validator
  alias DBConnection.EncodeError
  alias Jason.EncodeError, as: JsonEncodeError
  alias Postgrex.Error, as: PostgresError

  @permission_fields ~w(id columns filter check presets row_limit allow_aggregations root_fields backend_only)a
  @defaults %{
    "columns" => [],
    "filter" => nil,
    "check" => nil,
    "presets" => nil,
    "row_limit" => nil,
    "allow_aggregations" => false,
    "root_fields" => nil,
    "backend_only" => false
  }
  @role_defaults %{"description" => nil, "lock_version" => 1}

  @doc "Checks a complete transition, then applies it on the migration connection."
  @spec run(module(), list(), :up | :down) :: :ok
  @spec run(module(), list(), :up | :down, keyword()) :: :ok
  def run(repo, steps, direction, opts \\ []) do
    unless repo.in_transaction?(), do: refuse(:no_transaction)
    unless Source.read_committed?(repo), do: refuse(:isolation, "read committed is required")
    source = source_options(repo, opts)
    cfg = Native.config(source)
    changes = steps |> Enum.map(&parse/1) |> Steps.orient(direction)
    unless Enum.uniq_by(changes, & &1.address) == changes, do: refuse(:invalid_step)

    previous = Rows.allow_system_writes(cfg)
    ids = lock_roles(cfg, changes)
    checked = Enum.map(changes, &compare(cfg, &1))
    :ok = apply_steps(cfg, checked, ids)
    :ok = validate(source)
    Rows.restore_system_writes(cfg, previous)
    :ok
  rescue
    error in [PostgresError, EncodeError, JsonEncodeError] ->
      refuse(:invalid_value, Store.error_text(error))
  end

  defp parse({address, opts}) when is_list(opts) do
    with true <- Keyword.keyword?(opts) and Enum.sort(Keyword.keys(opts)) == [:from, :to],
         {:ok, from, to} <- Steps.sides(address, opts) do
      %{address: address, from: normalize(address, from), to: normalize(address, to)}
    else
      {:error, error} -> raise error
      _ -> refuse(:invalid_step)
    end
  end

  defp parse(_), do: refuse(:invalid_step)

  defp normalize(_, :absent), do: :absent

  defp normalize({:role, _}, %{"id" => id} = value) do
    unless Policy.role_id?(id), do: refuse(:invalid_value)

    for key <- ~w(inserted_at updated_at),
        Map.has_key?(value, key),
        not is_binary(value[key]),
        do: refuse(:invalid_value)

    value
    |> fields(~w(id description lock_version inserted_at updated_at))
    |> defaults(@role_defaults)
  end

  defp normalize({:role, _}, _), do: refuse(:invalid_value)

  defp normalize({:permission, _, _, _}, value) when is_map(value) do
    if Map.has_key?(value, "id") and not Policy.role_id?(value["id"]), do: refuse(:invalid_value)
    value |> fields(Enum.map(@permission_fields, &Atom.to_string/1)) |> defaults(@defaults)
  end

  defp normalize({:relationship, _, _, _}, value),
    do: fields(value, ~w(target_schema target_table local_columns remote_columns))

  defp normalize(_, value), do: fields(value, [])
  defp defaults(value, defaults), do: Map.merge(defaults, value)

  defp fields(value, keys) when is_map(value) do
    if Map.keys(value) -- keys == [], do: value, else: refuse(:invalid_value)
  end

  defp fields(_, _), do: refuse(:invalid_value)

  defp lock_roles(cfg, changes) do
    names =
      Enum.flat_map(changes, fn
        %{address: {:role, name}} -> [name]
        %{address: {:permission, name, _, _}} -> [name]
        %{address: {:function_permission, _, name}} -> [name]
        _ -> []
      end)

    Rows.lock_system_roles(cfg, names)
  end

  defp compare(cfg, %{address: address, from: from} = step) do
    current = read(cfg, address, :for_update)
    # Compare policy, including the system role UUID. Local row identifiers
    # and timestamps travel with drops for restoration but vary by install.
    generated =
      case address do
        {:role, _} -> ~w(inserted_at updated_at)
        {:permission, _, _, _} -> ["id"]
        _ -> []
      end

    ensure!(Steps.check_from(address, policy(from, generated), policy(current, generated)))
    %{step | from: current, to: preserve(step.to, current, generated)}
  end

  defp policy(:absent, _), do: :absent
  defp policy(value, keys), do: Map.drop(value, keys)

  defp preserve(value, current, keys) when is_map(value) and is_map(current),
    do: Map.merge(value, Map.take(current, keys))

  defp preserve(value, _, _), do: value

  @doc "Returns a stored system policy value for the migration generator."
  @spec fetch(module(), tuple()) :: map() | :absent
  @spec fetch(module(), tuple(), keyword()) :: map() | :absent
  def fetch(repo, address, opts \\ []),
    do: repo |> source_options(opts) |> Native.config() |> read(address, :none)

  defp read(cfg, address, lock) do
    case Rows.step_row(cfg, address, lock) do
      :invalid_address -> refuse(:invalid_step)
      :absent -> :absent
      {raw, implied} -> raw |> Loader.decode() |> Map.drop(implied)
    end
  end

  defp apply_steps(_cfg, [], _ids), do: :ok

  defp apply_steps(cfg, [step | rest], ids),
    do: apply_steps(cfg, rest, apply_step(cfg, step, ids))

  defp apply_step(_, %{from: same, to: same}, ids), do: ids

  defp apply_step(cfg, %{address: address, to: :absent}, ids) do
    ensure!(Steps.dependents(address, blockers(cfg, address)))
    remove(cfg, address)
    forget(ids, address)
  end

  defp apply_step(cfg, %{address: {:role, name}, from: old, to: value}, ids) do
    if old != :absent and old["id"] != value["id"], do: refuse(:invalid_value)

    if old == :absent do
      Rows.insert_system_role!(cfg, name, value)
      Map.put(ids, name, value["id"])
    else
      Rows.update_system_role!(cfg, name, value)
      ids
    end
  end

  defp apply_step(cfg, %{address: address, from: old, to: value}, ids) do
    if old != :absent, do: remove(cfg, address)
    insert(cfg, address, value, ids)
    ids
  end

  defp forget(ids, {:role, name}), do: Map.delete(ids, name)
  defp forget(ids, _), do: ids

  defp remove(cfg, address) do
    if Rows.delete_step(cfg, address) == :invalid_address, do: refuse(:invalid_step)
  end

  defp insert(cfg, {:tracked_table, {schema, name}}, _, _),
    do: Rows.insert_tracked_table!(cfg, schema, name)

  defp insert(cfg, {:tracked_function, {schema, name}}, _, _),
    do: Rows.insert_tracked_function!(cfg, schema, name)

  defp insert(cfg, {:function_permission, {schema, name}, role}, _, ids),
    do: Rows.insert_function_permission!(cfg, schema, name, role_id(ids, role))

  defp insert(cfg, {:relationship, ref, kind, name}, value, _),
    do: Rows.insert_relationship!(cfg, ref, kind, name, value)

  defp insert(cfg, {:permission, role, ref, op}, value, ids) do
    fields = Map.new(@permission_fields, &{&1, value[Atom.to_string(&1)]})

    Policy.insert_permission!(
      cfg,
      role_id(ids, role),
      Map.merge(fields, %{table: ref, operation: op})
    )
  end

  defp role_id(ids, role) do
    case ids do
      %{^role => id} -> id
      _ -> refuse(:missing_parent)
    end
  end

  @doc "Lists system dependents that can be included in an explicit drop."
  @spec dependents(module(), tuple()) :: [tuple()]
  @spec dependents(module(), tuple(), keyword()) :: [tuple()]
  def dependents(repo, address, opts \\ []) do
    repo
    |> source_options(opts)
    |> Native.config()
    |> dependencies(address)
    |> Enum.filter(&is_tuple/1)
  end

  defp source_options(repo, opts), do: [repo: repo] ++ Keyword.validate!(opts, [:prefix])

  defp blockers(cfg, address) do
    cfg |> dependencies(address) |> Enum.map(&category/1) |> Enum.uniq()
  end

  defp category(address) when is_tuple(address), do: Atom.to_string(elem(address, 0))
  defp category(key), do: key

  defp dependencies(cfg, {:role, name}) do
    blocked = if Rows.role_referenced?(cfg, name), do: ["assignments or tenant roles"], else: []

    blocked ++
      permissions(Rows.role_permissions(cfg, name)) ++
      functions(Rows.role_function_grants(cfg, name))
  end

  defp dependencies(cfg, {:tracked_table, {schema, table}}) do
    relationships =
      for [s, t, kind, name] <- Rows.table_relationships(cfg, schema, table),
          do: {:relationship, {s, t}, Loader.kind(kind), name}

    permissions(Rows.table_permissions(cfg, schema, table)) ++ relationships
  end

  defp dependencies(cfg, {:tracked_function, {schema, name}}),
    do: functions(Rows.function_grants(cfg, schema, name))

  defp dependencies(_, _), do: []

  defp permissions(rows) do
    Enum.map(rows, fn
      [nil, _, _, _] -> "tenant permissions"
      [role, s, t, operation] -> {:permission, role, {s, t}, Loader.operation(operation)}
    end)
  end

  defp functions(rows), do: for([s, f, role] <- rows, do: {:function_permission, {s, f}, role})

  defp validate(source) do
    with {:ok, snapshot} <- Native.load_current_transaction(source),
         validated = Validator.validate(snapshot, Postgres),
         :ok <- DiagnosticFormat.denied(validated.diagnostics),
         [] <- Snapshot.denied(validated) do
      :ok
    else
      {:error, reason} -> refuse(:validation, Store.error_text(reason))
      _denied -> refuse(:denied)
    end
  end

  defp ensure!(:ok), do: :ok
  defp ensure!({:error, error}), do: raise(error)

  @spec refuse(atom()) :: no_return()
  @spec refuse(atom(), String.t() | nil) :: no_return()
  defp refuse(kind, detail \\ nil) do
    detail = if detail, do: ": " <> detail
    raise Error, kind: kind, message: "native migration refused (#{kind})#{detail}"
  end
end
