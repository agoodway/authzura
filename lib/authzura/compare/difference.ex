defmodule Authzura.Compare.Difference do
  @moduledoc """
  One difference `Authzura.Compare` found.

    * `:kind` - what differs: `:role`, `:table`, `:relationship`, `:function`,
      `:function_grant` or `:permission`; `:denied` for something a source
      refuses to load; or `:warning` for a warning that was not accepted
    * `:side` - `:hasura` or `:native` when only that side holds the object,
      denies it or warns about it, and `:both` when both hold it
    * `:role`, `:table`, `:function`, `:operation`, `:relationship` - the
      address. Roles are names, never native role ids
    * `:field` - the field that differs, or the field a denial names
    * `:detail` - `nil`, or for `:columns` the names each side holds alone, or
      `:missing` for an object both sides declare and the database lacks, or
      for `:denied` and `:warning` the bounded kind of the reason, which for
      an unsupported setting is the setting, such as `:computed_fields`

  A difference never carries a filter, a literal or a session value.
  """

  alias Authzura.Model.{Diagnostic, Permission, Snapshot, Table}
  alias Authzura.Sources.Hasura.Metadata
  alias Authzura.Store

  # The permission field a diagnostic's path starts with, in either source's
  # spelling.
  @path_fields %{
    "columns" => :columns,
    "filter" => :filter,
    "check" => :check,
    "set" => :presets,
    "presets" => :presets,
    "limit" => :limit,
    "allow_aggregations" => :allow_aggregations,
    "query_root_fields" => :root_fields,
    "root_fields" => :root_fields,
    "backend_only" => :backend_only
  }

  defstruct [:kind, :side, :role, :table, :function, :operation, :relationship, :field, :detail]

  @type kind ::
          :role
          | :table
          | :relationship
          | :function
          | :function_grant
          | :permission
          | :denied
          | :warning

  @type field ::
          :columns
          | :filter
          | :check
          | :presets
          | :limit
          | :allow_aggregations
          | :root_fields
          | :backend_only
          | :kind
          | :target
          | :mapping

  @type detail ::
          nil
          | :missing
          | atom()
          | {atom(), atom()}
          | %{only_hasura: [String.t()], only_native: [String.t()]}

  @type t :: %__MODULE__{
          kind: kind(),
          side: :hasura | :native | :both | nil,
          role: String.t() | nil,
          table: Table.table_ref() | nil,
          function: Snapshot.function_ref() | nil,
          operation: Permission.operation() | nil,
          relationship: String.t() | nil,
          field: field() | nil,
          detail: detail()
        }

  @doc false
  # What `side` refused (`:denied`) or warned about (`:warning`), without the diagnostic's values.
  @spec from_diagnostic(Diagnostic.t(), :denied | :warning, :hasura | :native) :: t()
  def from_diagnostic(%Diagnostic{} = diagnostic, kind, side) do
    %__MODULE__{
      kind: kind,
      side: side,
      role: diagnostic.role,
      table: diagnostic.table,
      function: diagnostic.function,
      operation: diagnostic.operation,
      relationship: relationship_name(diagnostic),
      field: field(diagnostic),
      detail: reason_kind(diagnostic.reason)
    }
  end

  @doc false
  # The kind `:accept_warnings` takes for `reason`.
  @spec reason_kind(term()) :: Store.error_kind()
  def reason_kind({:unsupported, setting}) when is_atom(setting), do: setting
  def reason_kind(reason), do: Store.error_kind(reason)

  # A finding about a table, and not about one of its permissions, is about a
  # relationship, whose name ends the path, or about the table's columns.
  defp relationship_name(%Diagnostic{reason: {:other_kind_columns, _names}}), do: nil

  defp relationship_name(%Diagnostic{table: {_, _}, operation: nil, path: path}),
    do: List.last(path)

  defp relationship_name(_diagnostic), do: nil

  defp field(%Diagnostic{reason: {:other_kind_columns, _names}}), do: :columns

  defp field(%Diagnostic{operation: operation, path: [name | _]}) when not is_nil(operation),
    do: @path_fields[name]

  defp field(_diagnostic), do: nil

  @doc false
  # The difference as a single line; see `Authzura.Compare.line/1`.
  @spec line(t()) :: String.t()
  def line(%__MODULE__{} = difference) do
    address =
      [
        difference.kind,
        difference.table && Metadata.label(difference.table),
        difference.function && "fn:" <> Metadata.label(difference.function),
        difference.operation,
        difference.role,
        difference.relationship,
        difference.field
      ]
      |> Enum.reject(&is_nil/1)
      |> Enum.join(" ")

    address <> ": " <> finding(difference)
  end

  defp finding(%__MODULE__{kind: kind, side: side, detail: detail})
       when kind in [:denied, :warning],
       do: if(detail, do: "#{side}, #{inspect(detail)}", else: to_string(side))

  defp finding(%__MODULE__{detail: :missing}), do: "missing from the database"

  defp finding(%__MODULE__{detail: %{only_hasura: hasura, only_native: native}}),
    do: "differs" <> only("hasura", hasura) <> only("native", native)

  defp finding(%__MODULE__{side: :both}), do: "differs"
  defp finding(%__MODULE__{side: side}), do: "only in #{side}"

  defp only(_side, []), do: ""
  defp only(side, names), do: ", only in #{side}: " <> Enum.join(names, ", ")
end
