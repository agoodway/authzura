defmodule Authzura.Sources.Hasura.Transition do
  @moduledoc """
  A pure, addressed edit of a Hasura v2 metadata document.

  A step names one object by address and the value it must hold before
  (`from:`) and after (`to:`), either of which may be `:absent`. `apply_steps/3`
  checks every `from` against the document, applies every `to` in the order
  written and returns the new document. Nothing cascades: dropping an object
  that still has dependents, or creating one under a missing parent, is an
  error, so a transition lists every dependent object itself.

  Values are the stored (normalized) form at the address:

    * source: the entry without `name`, `tables` and `functions`
    * table: the entry without `table`, permissions and relationships
    * permission and relationship: the entry without `role` or `name`
    * function: the entry without `function` and `permissions`
    * function permission: the entry without `role`

  A created or restored entry goes to its engine-sorted position (tables and
  functions by `{schema, name}`, permissions by role, relationships by name).
  Function permissions keep input order; a step on one may carry `at:`, the
  index to insert at (appended when absent); a drop of one must carry `at:`
  equal to its current index. The engine always stores the sorted lists
  sorted, so a sorted insert is exact. `%{}` is a real value;
  `:absent` is the only marker for no object. Objects a step does not
  address are returned exactly as stored.
  """

  alias Authzura.Sources.Hasura.Metadata
  alias Authzura.Sources.Hasura.Normalize
  alias Authzura.Sources.Hasura.Normalize.Parse
  alias Authzura.Sources.Hasura.Transition.Error
  alias Authzura.Util

  @type source :: String.t()
  @type qualified :: {String.t(), String.t()}
  @type operation :: :select | :insert | :update | :delete
  @type address ::
          {:source, source()}
          | {:table, source(), qualified()}
          | {:permission, source(), qualified(), operation(), String.t()}
          | {:relationship, source(), qualified(), :object | :array, String.t()}
          | {:function, source(), qualified()}
          | {:function_permission, source(), qualified(), String.t()}

  @type value :: map()
  @type step ::
          {address(), [from: value() | :absent, to: value() | :absent, at: non_neg_integer()]}

  @permission_sections Map.new(Metadata.operations(), fn {key, op} -> {op, key} end)
  @relationship_sections Map.new(Metadata.relationship_sections(), fn {key, kind} ->
                           {kind, key}
                         end)
  @table_dependents Map.values(@permission_sections) ++ Map.values(@relationship_sections)

  defmodule Spec do
    @moduledoc false
    # How one level of the document holds the entries an address names.
    @type t :: %__MODULE__{
            list_key: String.t(),
            id_key: String.t(),
            id: term(),
            stored_id: term(),
            sort_key: (map() -> term()),
            dependents: [String.t()],
            keep_empty: boolean(),
            defaults: map(),
            positional: boolean()
          }
    @enforce_keys [:list_key, :id_key, :id, :stored_id, :sort_key]
    defstruct [
      :list_key,
      :id_key,
      :id,
      :stored_id,
      :sort_key,
      dependents: [],
      keep_empty: false,
      defaults: %{},
      positional: false
    ]
  end

  @doc "The document with no sources."
  @spec empty() :: map()
  def empty, do: %{"version" => 3, "sources" => []}

  @doc "A readable, unique label for an address, for messages and sort keys."
  @spec label(term()) :: String.t()
  def label({:source, source}), do: "source #{source}"
  def label({:table, source, table}), do: "#{label({:source, source})}, table #{ref(table)}"

  def label({:permission, source, table, op, role}),
    do: "#{label({:table, source, table})}, #{op} permission for role #{role}"

  def label({:relationship, source, table, kind, name}),
    do: "#{label({:table, source, table})}, #{kind} relationship #{name}"

  def label({:function, source, function}),
    do: "#{label({:source, source})}, function #{ref(function)}"

  def label({:function_permission, source, function, role}),
    do: "#{label({:function, source, function})}, function permission for role #{role}"

  def label(_address), do: "unknown address"

  defp ref({schema, name} = qualified) when is_binary(schema) and is_binary(name),
    do: Metadata.label(qualified)

  defp ref(_other), do: "unknown"

  @doc """
  The value stored at `address`, or `:error` when there is none (also when a
  parent is missing or the address is unknown).
  """
  @spec fetch(map(), address()) :: {:ok, value()} | :error
  def fetch(document, address) do
    with {:ok, ancestors, spec} <- locate(address),
         {:ok, container, _trail} <- descend(document, ancestors, []),
         %{} = entry <- find(container, spec) do
      {:ok, strip(entry, spec)}
    else
      :error -> :error
      {:error, _missing_parent} -> :error
      nil -> :error
    end
  end

  @doc "The value stored at `address`, or `:absent` when `fetch/2` finds none."
  @spec get(map(), address()) :: value() | :absent
  def get(document, address) do
    case fetch(document, address) do
      {:ok, value} -> value
      :error -> :absent
    end
  end

  @doc """
  Applies `steps` in order (`:up`) or swapped and in reverse order (`:down`).
  """
  @spec apply_steps(map(), [step()], :up | :down) :: {:ok, map()} | {:error, Error.t()}
  def apply_steps(document, steps, direction)
      when direction in [:up, :down] and is_list(steps) do
    with {:ok, parsed} <- Util.map_ok(steps, &parse_step/1) do
      parsed
      |> orient(direction)
      |> Util.reduce_ok(document, &run(&2, &1))
    end
  end

  def apply_steps(_document, _steps, _direction),
    do: {:error, error(:invalid_step, nil, "steps are not a list")}

  @doc "Replays `steps` up from `empty/0`, as the baseline does."
  @spec replay([step()]) :: {:ok, map()} | {:error, Error.t()}
  def replay(steps), do: apply_steps(empty(), steps, :up)

  @doc false
  # The keys of a table entry that hold its permissions and relationships.
  @spec table_dependents() :: [String.t()]
  def table_dependents, do: @table_dependents

  defp orient(parsed, :up), do: parsed

  defp orient(parsed, :down),
    do: parsed |> Enum.reverse() |> Enum.map(&%{&1 | from: &1.to, to: &1.from})

  # Step parsing.

  defp parse_step({address, opts}) when is_list(opts) do
    with {:ok, ancestors, spec} <- locate_step(address),
         {:ok, from} <- side(opts, :from, address),
         {:ok, to} <- side(opts, :to, address),
         :ok <- sides(spec, address, from, to),
         :ok <- value(spec, address, from),
         :ok <- value(spec, address, to),
         {:ok, at} <- position(spec, address, opts) do
      {:ok, %{address: address, ancestors: ancestors, spec: spec, from: from, to: to, at: at}}
    end
  end

  defp parse_step(step),
    do: {:error, error(:invalid_step, step, "a step is {address, from: ..., to: ...}")}

  defp locate_step(address) do
    case locate(address) do
      {:ok, ancestors, spec} -> {:ok, ancestors, spec}
      :error -> {:error, error(:invalid_step, address, "unknown address")}
    end
  end

  defp side(opts, key, address) do
    case Keyword.fetch(opts, key) do
      {:ok, value} -> {:ok, value}
      :error -> {:error, error(:invalid_step, address, "missing #{key}")}
    end
  end

  defp sides(_spec, address, :absent, :absent),
    do:
      {:error,
       error(
         :invalid_step,
         address,
         "from and to are both absent; one of them must be a value (fill in to: with the value to create)"
       )}

  defp sides(_spec, _address, _from, _to), do: :ok

  defp value(_spec, _address, :absent), do: :ok

  defp value(spec, address, value) when is_map(value) do
    if Enum.any?([spec.id_key | spec.dependents], &Map.has_key?(value, &1)),
      do: {:error, error(:invalid_step, address, "the value carries its identity or dependents")},
      else: :ok
  end

  defp value(_spec, address, _value),
    do: {:error, error(:invalid_step, address, "a value is a map or :absent")}

  defp position(spec, address, opts) do
    case {Keyword.fetch(opts, :at), spec.positional} do
      {:error, _} -> {:ok, nil}
      {{:ok, at}, true} when is_integer(at) and at >= 0 -> {:ok, at}
      _ -> {:error, error(:invalid_step, address, "at: is a position on a function permission")}
    end
  end

  # Addresses.

  # `{:ok, ancestors, leaf}`, ancestors outermost first as `{address, spec}`.
  defp locate({:source, source}) when is_binary(source), do: {:ok, [], source_spec(source)}

  defp locate({:table, source, table}) when is_binary(source) do
    with {:ok, spec} <- table_spec(table), do: {:ok, [source_parent(source)], spec}
  end

  defp locate({:permission, source, table, op, role})
       when is_binary(source) and is_binary(role) do
    with {:ok, key} <- Map.fetch(@permission_sections, op),
         {:ok, parents} <- table_parents(source, table) do
      {:ok, parents, section_spec(key, "role", role)}
    end
  end

  defp locate({:relationship, source, table, kind, name})
       when is_binary(source) and is_binary(name) do
    with {:ok, key} <- Map.fetch(@relationship_sections, kind),
         {:ok, parents} <- table_parents(source, table) do
      {:ok, parents, section_spec(key, "name", name)}
    end
  end

  defp locate({:function, source, function}) when is_binary(source) do
    with {:ok, spec} <- function_spec(function), do: {:ok, [source_parent(source)], spec}
  end

  defp locate({:function_permission, source, function, role})
       when is_binary(source) and is_binary(role) do
    with {:ok, spec} <- function_spec(function) do
      parents = [source_parent(source), {{:function, source, function}, spec}]
      {:ok, parents, %{section_spec("permissions", "role", role) | positional: true}}
    end
  end

  defp locate(_address), do: :error

  defp table_parents(source, table) do
    with {:ok, spec} <- table_spec(table),
         do: {:ok, [source_parent(source), {{:table, source, table}, spec}]}
  end

  defp source_parent(source), do: {{:source, source}, source_spec(source)}

  defp source_spec(source) do
    %Spec{
      list_key: "sources",
      id_key: "name",
      id: Normalize.source_key(source),
      stored_id: source,
      sort_key: &Normalize.source_key(&1["name"]),
      dependents: ["tables", "functions"],
      keep_empty: true,
      defaults: %{"tables" => []}
    }
  end

  defp table_spec({schema, name} = table) when is_binary(schema) and is_binary(name) do
    {:ok,
     %Spec{
       list_key: "tables",
       id_key: "table",
       id: table,
       stored_id: %{"schema" => schema, "name" => name},
       sort_key: &qualified_key(&1["table"]),
       dependents: @table_dependents,
       keep_empty: true
     }}
  end

  defp table_spec(_table), do: :error

  defp function_spec({schema, name} = function) when is_binary(schema) and is_binary(name) do
    {:ok,
     %Spec{
       list_key: "functions",
       id_key: "function",
       id: function,
       stored_id: %{"schema" => schema, "name" => name},
       sort_key: &qualified_key(&1["function"]),
       dependents: ["permissions"]
     }}
  end

  defp function_spec(_function), do: :error

  defp section_spec(list_key, id_key, id) do
    %Spec{
      list_key: list_key,
      id_key: id_key,
      id: id,
      stored_id: id,
      sort_key: &Map.get(&1, id_key)
    }
  end

  defp qualified_key(%{"schema" => _, "name" => _} = entry), do: Parse.identity_key(entry)
  defp qualified_key(_entry), do: nil

  # Walking and rebuilding.

  defp descend(container, [], trail), do: {:ok, container, trail}

  defp descend(container, [{address, spec} | rest], trail) do
    entries = Map.get(container, spec.list_key, [])

    case Enum.find_index(entries, &matches?(&1, spec)) do
      nil ->
        {:error, address}

      index ->
        descend(Enum.at(entries, index), rest, [
          {container, spec.list_key, entries, index} | trail
        ])
    end
  end

  defp rebuild(child, trail) do
    Enum.reduce(trail, child, fn {container, key, entries, index}, child ->
      Map.put(container, key, List.replace_at(entries, index, child))
    end)
  end

  defp matches?(entry, spec), do: spec.sort_key.(entry) == spec.id

  defp find(container, spec),
    do: container |> Map.get(spec.list_key, []) |> Enum.find(&matches?(&1, spec))

  defp strip(entry, spec), do: Map.drop(entry, [spec.id_key | spec.dependents])

  # Running one step.

  defp run(document, %{address: address, ancestors: ancestors} = step) do
    case descend(document, ancestors, []) do
      {:ok, container, trail} ->
        with {:ok, container} <- change(container, step) do
          {:ok, rebuild(container, trail)}
        end

      {:error, parent} ->
        {:error, error(:missing_parent, address, "#{label(parent)} is not in the document")}
    end
  end

  defp change(container, %{spec: spec, address: address, from: from, to: to, at: at}) do
    entries = Map.get(container, spec.list_key, [])

    {index, existing} =
      case Enum.find_index(entries, &matches?(&1, spec)) do
        nil -> {nil, nil}
        index -> {index, Enum.at(entries, index)}
      end

    with :ok <- check_from(address, from, current(existing, spec)) do
      write(container, {spec, address, entries, index, existing, at}, to)
    end
  end

  defp current(nil, _spec), do: :absent
  defp current(entry, spec), do: strip(entry, spec)

  defp write(container, {spec, address, entries, index, entry, at}, :absent),
    do: drop(container, spec, address, entries, index, entry, at)

  defp write(container, {spec, address, entries, _index, nil, at}, value) do
    with :ok <- check_insert_at(spec, address, entries, at),
         do: {:ok, insert(container, spec, entries, value, at)}
  end

  defp write(container, {spec, _address, entries, index, entry, _at}, value),
    do: {:ok, replace(container, spec, entries, index, entry, value)}

  # `==`, so numbers compare as JSON does (`1 == 1.0`).
  defp check_from(_address, from, current) when from == current, do: :ok

  defp check_from(address, from, current),
    do:
      {:error, error(:mismatch, address, "expected #{summary(from)}, stored #{summary(current)}")}

  defp drop(container, spec, address, entries, index, entry, at) do
    with :ok <- check_position(spec, address, index, at) do
      case Enum.filter(spec.dependents, &(Map.get(entry, &1) not in [nil, []])) do
        [] -> {:ok, put_entries(container, spec, List.delete_at(entries, index))}
        keys -> {:error, error(:has_dependents, address, "still holds #{Enum.join(keys, ", ")}")}
      end
    end
  end

  # An ordered list keeps no sort key, so a drop states the index it removes
  # and the matching restore inserts there.
  defp check_position(%{positional: true}, address, index, at) when at != index,
    do: {:error, error(:mismatch, address, "at: must be the entry's current index")}

  defp check_position(_spec, _address, _index, _at), do: :ok

  defp check_insert_at(%{positional: true}, address, entries, at)
       when is_integer(at) and at > length(entries),
       do: {:error, error(:invalid_step, address, "at: is past the end of the list")}

  defp check_insert_at(_spec, _address, _entries, _at), do: :ok

  defp insert(container, spec, entries, value, at) do
    entry = spec.defaults |> Map.merge(value) |> Map.put(spec.id_key, spec.stored_id)
    {before, rest} = split(spec, entries, entry, at)
    put_entries(container, spec, before ++ [entry | rest])
  end

  defp split(%{positional: true}, entries, _entry, at) when is_integer(at),
    do: Enum.split(entries, at)

  defp split(%{positional: true}, entries, _entry, nil), do: {entries, []}

  defp split(spec, entries, entry, _at) do
    key = spec.sort_key.(entry)
    Enum.split_while(entries, &(spec.sort_key.(&1) < key))
  end

  defp replace(container, spec, entries, index, entry, value) do
    kept = Map.take(entry, spec.dependents)
    new = value |> Map.merge(kept) |> Map.put(spec.id_key, spec.stored_id)
    put_entries(container, spec, List.replace_at(entries, index, new))
  end

  defp put_entries(container, %{keep_empty: false, list_key: key}, []),
    do: Map.delete(container, key)

  defp put_entries(container, %{list_key: key}, entries), do: Map.put(container, key, entries)

  # Errors.

  defp error(kind, address, detail),
    do: Error.exception(kind: kind, address: address, detail: detail)

  defp summary(:absent), do: "absent"

  defp summary(value) when is_map(value),
    do: "a value with keys [#{value |> Map.keys() |> Enum.sort() |> Enum.join(", ")}]"
end
