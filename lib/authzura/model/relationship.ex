defmodule Authzura.Model.Relationship do
  @moduledoc """
  A relationship from one table to another, with its column mapping.

  `preloadable?` defaults to `false`: `Authzura.Validator` grants it at load
  only when preloads can batch the mapping's key kinds safely. A relationship
  that is not preloadable still works in filters.
  """

  alias Authzura.Model.Table
  alias Authzura.Util

  @max_pairs 8

  @enforce_keys [:name, :kind, :target, :mapping]
  defstruct [:name, :kind, :target, :mapping, preloadable?: false]

  @type t :: %__MODULE__{
          name: String.t(),
          kind: :object | :array,
          target: Table.table_ref(),
          mapping: [{local :: String.t(), remote :: String.t()}],
          preloadable?: boolean()
        }

  @doc "Checks the mapping size and both column names in every pair."
  @spec check_mapping([{String.t(), String.t()}], Table.t(), Table.t()) :: :ok | {:error, term()}
  def check_mapping(mapping, _table, _target) when length(mapping) > @max_pairs,
    do: {:error, {:too_many_column_pairs, length(mapping)}}

  def check_mapping(mapping, table, target) do
    Util.first_error(mapping, fn {local, remote} ->
      with :ok <- column_present(table, local), do: column_present(target, remote)
    end)
  end

  defp column_present(%Table{columns: columns}, column) when is_map_key(columns, column), do: :ok
  defp column_present(table, column), do: {:error, {:unknown_column, Table.ref(table), column}}
end
