defmodule Authzura.Migration.Steps do
  @moduledoc false

  alias Authzura.Migration.Error

  @typep direction :: :up | :down
  @typep failure :: (atom(), term(), String.t() -> Exception.t())
  @typep result :: :ok | {:error, Exception.t()}

  @doc "Orders raw steps in the direction of execution."
  @spec ordered([step], direction()) :: [step] when step: term()
  def ordered(steps, :up), do: steps
  def ordered(steps, :down), do: Enum.reverse(steps)

  @doc "The side of a raw step that must match the stored value."
  @spec checked(direction()) :: :from | :to
  def checked(:up), do: :from
  def checked(:down), do: :to

  @doc "Orients parsed steps so that the checked side is always from."
  @spec orient([map()], direction()) :: [map()]
  def orient(steps, :up), do: steps

  def orient(steps, :down),
    do: steps |> ordered(:down) |> Enum.map(&%{&1 | from: &1.to, to: &1.from})

  @doc "Requires both sides, at least one of which must be present."
  @spec sides(term(), keyword(), failure()) :: {:ok, term(), term()} | {:error, Exception.t()}
  def sides(address, opts, error \\ &refusal/3) do
    with {:ok, from} <- side(opts, :from, address, error),
         {:ok, to} <- side(opts, :to, address, error) do
      present(address, from, to, error)
    end
  end

  defp side(opts, key, address, error) do
    case Keyword.fetch(opts, key) do
      {:ok, value} -> {:ok, value}
      :error -> {:error, error.(:invalid_step, address, "missing #{key}")}
    end
  end

  defp present(address, :absent, :absent, error),
    do:
      {:error,
       error.(
         :invalid_step,
         address,
         "from and to are both absent; one of them must be a value (fill in to: with the value to create)"
       )}

  defp present(_address, from, to, _error), do: {:ok, from, to}

  @doc "Compares normalized stored values using JSON number equality."
  @spec same?(term(), term()) :: boolean()
  def same?(left, right), do: left == right

  @doc "Refuses a mismatched checked side without embedding permission values."
  @spec check_from(term(), term(), term(), failure()) :: result()
  def check_from(address, from, current, error \\ &refusal/3) do
    if same?(from, current) do
      :ok
    else
      detail = "expected #{summary(from)}, stored #{summary(current)}"
      {:error, error.(:mismatch, address, detail)}
    end
  end

  @doc "Refuses a drop when the backend found dependent objects."
  @spec dependents(term(), [String.t()], failure()) :: result()
  def dependents(address, keys, error \\ &refusal/3)
  def dependents(_address, [], _error), do: :ok

  def dependents(address, keys, error),
    do: {:error, error.(:has_dependents, address, "still holds #{Enum.join(keys, ", ")}")}

  defp summary(:absent), do: "absent"

  defp summary(value) when is_map(value),
    do: "a value with keys [#{value |> Map.keys() |> Enum.sort() |> Enum.join(", ")}]"

  defp refusal(kind, address, detail) do
    label =
      case address do
        tuple when is_tuple(tuple) and tuple_size(tuple) > 0 and is_atom(elem(tuple, 0)) ->
          elem(tuple, 0)

        _ ->
          :step
      end

    %Error{kind: kind, message: "native migration refused: #{kind} at #{label} (#{detail})"}
  end
end
