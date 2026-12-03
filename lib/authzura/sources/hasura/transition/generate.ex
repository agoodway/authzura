defmodule Authzura.Sources.Hasura.Transition.Generate do
  @moduledoc false
  # The steps the migration generator writes for a list of addresses, read
  # from the stored document. Pure: what the database decides (the table each
  # relationship resolves to) arrives as `:targets`, from
  # `Authzura.Sources.Hasura.MigrationGenerator`.
  #
  #   * `steps/3` without `:drop` gives one step per address, with `from:` the
  #     stored value (or `:absent`) and `to:` a copy of it for the developer to
  #     edit.
  #   * `steps/3` with `drop: true` gives drop steps. Dropping a table or
  #     function also drops what `Transition.apply_steps/3` refuses to leave
  #     behind, in an order it accepts, each dependent before its parent:
  #
  #       1. function permissions, the highest index first, each with `at:`
  #       2. permissions
  #       3. relationships on the table, then the relationships of other tables
  #          that resolve to it (`:targets`)
  #       4. the table or function itself
  #
  #     A source is never dropped. `:targets` maps each relationship address to
  #     the table it resolves to, so a relationship that reaches its target
  #     through a foreign key is found as well.
  #
  # Every stored value comes from `Transition.Baseline.steps/1`, which lists
  # each address in the document with its value.

  alias Authzura.Sources.Hasura.Transition
  alias Authzura.Sources.Hasura.Transition.Baseline
  alias Authzura.Util

  @doc """
  The steps for `addresses` against `document` (nil when nothing is stored).
  Options: `:drop` and `:targets` (see the module comments).
  """
  @spec steps(map() | nil, [Transition.address()], keyword()) ::
          {:ok, [Transition.step()]} | {:error, String.t()}
  def steps(document, addresses, opts \\ []) do
    document = document || Transition.empty()
    stored = Baseline.steps(document)
    addresses = Enum.uniq(addresses)

    if Keyword.get(opts, :drop, false),
      do: drops(stored, addresses, Keyword.get(opts, :targets, %{})),
      else: copies(document, addresses, stored)
  end

  defp copies(document, addresses, stored) do
    steps =
      for address <- addresses do
        value = Transition.get(document, address)
        {address, [from: value, to: value] ++ position(stored, address, value)}
      end

    case Enum.find(steps, &missing_source?/1) do
      {address, _opts} -> {:error, "#{Transition.label(address)} is not in the metadata"}
      nil -> {:ok, steps}
    end
  end

  # A function permission copy carries the index it is stored at.
  defp position(_stored, _address, :absent), do: []

  defp position(stored, {:function_permission, _source, _function, _role} = address, _value) do
    case List.keyfind(stored, address, 0) do
      {_address, opts} -> [at: opts[:at]]
      nil -> []
    end
  end

  defp position(_stored, _address, _value), do: []

  # Only a source that exists can be addressed: nothing creates one.
  defp missing_source?({{:source, _name}, from: :absent, to: :absent}), do: true
  defp missing_source?(_step), do: false

  defp drops(_stored, [], _targets), do: {:error, "--drop needs an address to drop"}

  defp drops(stored, addresses, targets) do
    with {:ok, groups} <- Util.map_ok(addresses, &drop(stored, &1, targets)) do
      {:ok, groups |> Enum.concat() |> Enum.uniq_by(&elem(&1, 0)) |> highest_index_first()}
    end
  end

  # Function permissions of one function drop highest stored index first, so
  # each `at:` is still its entry's index when the step runs. The sorted
  # entries take the slots the function's permission drops held.
  defp highest_index_first(steps) do
    sorted =
      steps
      |> Enum.filter(&match?({{:function_permission, _, _, _}, _opts}, &1))
      |> Enum.sort_by(fn {_address, opts} -> -opts[:at] end)
      |> Enum.group_by(&function_of/1)

    {ordered, _rest} = Enum.map_reduce(steps, sorted, &take_sorted/2)
    ordered
  end

  defp take_sorted({{:function_permission, _, _, _}, _opts} = step, sorted) do
    key = function_of(step)
    [next | rest] = Map.fetch!(sorted, key)
    {next, Map.put(sorted, key, rest)}
  end

  defp take_sorted(step, sorted), do: {step, sorted}

  defp function_of({{:function_permission, source, function, _role}, _opts}),
    do: {source, function}

  defp drop(_stored, {:source, _name}, _targets), do: {:error, "nothing drops a source"}

  defp drop(stored, address, targets) do
    case List.keyfind(stored, address, 0) do
      nil ->
        {:error, "#{Transition.label(address)} is absent, so there is nothing to drop"}

      {_address, opts} ->
        {:ok, dependents(stored, address, targets) ++ [drop_step(address, opts)]}
    end
  end

  defp dependents(stored, {:table, source, table}, targets) do
    permissions = Enum.filter(stored, &match?({{:permission, ^source, ^table, _, _}, _}, &1))

    relationships =
      Enum.filter(stored, fn {address, _opts} ->
        match?({:relationship, ^source, ^table, _, _}, address) or
          (match?({:relationship, ^source, _, _, _}, address) and
             Map.get(targets, address) == table)
      end)

    Enum.map(permissions ++ relationships, fn {address, opts} -> drop_step(address, opts) end)
  end

  # Ordered highest index first by `highest_index_first/1`.
  defp dependents(stored, {:function, source, function}, _targets) do
    for {{:function_permission, ^source, ^function, _}, opts} = {address, _} <- stored,
        do: drop_step(address, opts)
  end

  defp dependents(_stored, _address, _targets), do: []

  # A function permission is dropped at its current index.
  defp drop_step({:function_permission, _source, _function, _role} = address, opts),
    do: {address, from: opts[:to], to: :absent, at: opts[:at]}

  defp drop_step(address, opts), do: {address, from: opts[:to], to: :absent}
end
