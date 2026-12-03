defmodule Authzura.DiagnosticFormat do
  @moduledoc false
  # Formats diagnostics and snapshot counts as the one-line text
  # `mix authzura.check` and `Authzura.Sources.Hasura.Apply` print.
  #
  # A line reads `severity role schema.table operation path: reason`; parts a
  # diagnostic does not carry print as `-`. No metadata is printed.

  alias Authzura.Model.{Diagnostic, Permission, Snapshot}
  alias Authzura.Sources.Hasura.Metadata

  @doc "One diagnostic as a single line."
  @spec line(Diagnostic.t()) :: String.t()
  def line(%Diagnostic{
        severity: severity,
        role: role,
        table: table,
        function: function,
        operation: operation,
        path: path,
        reason: reason
      }) do
    "#{severity} #{part(role)} #{target(table, function)} #{part(operation)} #{path(path)}: #{inspect(reason)}"
  end

  defp part(nil), do: "-"
  defp part(value), do: to_string(value)

  # A table prints as `schema.name`, a function as `fn:schema.name`.
  defp target(nil, nil), do: "-"
  defp target(nil, function), do: "fn:" <> Metadata.label(function)
  defp target(table, _function), do: Metadata.label(table)

  defp path([]), do: "-"
  defp path(path), do: Enum.join(path, ".")

  @doc "The counts line: tables, select permissions, functions, denied and warnings."
  @spec summary(Snapshot.t()) :: String.t()
  def summary(%Snapshot{
        tables: tables,
        permissions: permissions,
        functions: functions,
        diagnostics: diagnostics
      }) do
    selects =
      permissions |> Map.values() |> Enum.filter(&match?(%Permission{operation: :select}, &1))

    denied = Enum.count(selects, &match?(%Permission{status: {:denied, _}}, &1))

    "#{map_size(tables)} tables, #{length(selects)} select permissions, " <>
      "#{map_size(functions)} functions, #{denied} denied, #{count(diagnostics, :warning)} warnings"
  end

  @doc "Passes each diagnostic's line, then the counts line, to `output`."
  @spec report(Snapshot.t(), (String.t() -> any())) :: :ok
  def report(%Snapshot{diagnostics: diagnostics} = snapshot, output)
      when is_function(output, 1) do
    Enum.each(diagnostics, &output.(line(&1)))
    output.(summary(snapshot))
    :ok
  end

  @doc """
  `:ok` when no diagnostic denies, else `{:denied, line}` with the
  `N denied` line every deny gate states.
  """
  @spec denied([Diagnostic.t()]) :: :ok | {:denied, String.t()}
  def denied(diagnostics) do
    case count(diagnostics, :deny) do
      0 -> :ok
      denied -> {:denied, "#{denied} denied"}
    end
  end

  @doc "The number of `diagnostics` at `severity`."
  @spec count([Diagnostic.t()], :deny | :warning) :: non_neg_integer()
  def count(diagnostics, severity),
    do: Enum.count(diagnostics, &match?(%Diagnostic{severity: ^severity}, &1))
end
