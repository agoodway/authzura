defmodule Authzura.Model.Snapshot do
  @moduledoc """
  An immutable view of every table, permission and function grant a source
  produced.

  `version` is opaque to Authzura; each source decides what it is.

  `functions` holds the explicit execute grants of the tracked functions: a
  function reference `{schema, name}` maps to the `MapSet` of roles allowed to
  execute it. A tracked function nobody may execute maps to an empty set, so
  "tracked, no grants" differs from "not tracked". Only grants written in the
  metadata are recorded; a source never infers one (see
  `Authzura.Sources.Hasura.Metadata`).
  """

  alias Authzura.Model.{Diagnostic, Permission, Table}

  @enforce_keys [:version]
  defstruct [:version, roles: %{}, tables: %{}, permissions: %{}, functions: %{}, diagnostics: []]

  @typedoc "A function's schema and name."
  @type function_ref :: {schema :: String.t(), name :: String.t()}

  @type t :: %__MODULE__{
          roles: %{String.t() => %{name: String.t(), system?: true}},
          tables: %{Table.table_ref() => Table.t()},
          permissions: %{
            {String.t(), Table.table_ref(), Permission.operation()} => Permission.t()
          },
          functions: %{function_ref() => MapSet.t(String.t())},
          version: term(),
          diagnostics: [Diagnostic.t()]
        }

  @doc "The name of `role`. A role `roles` does not list, as every Hasura role, is its own name."
  @spec role_name(t(), role) :: role when role: String.t() | nil
  def role_name(%__MODULE__{roles: roles}, role) do
    case roles do
      %{^role => %{name: name}} -> name
      _unlisted -> role
    end
  end

  @doc "The names of every role listed, or named by a permission or an execute grant."
  @spec role_names(t()) :: MapSet.t(String.t())
  def role_names(%__MODULE__{roles: roles, permissions: permissions} = snapshot) do
    permitted = for {role, _table, _operation} <- Map.keys(permissions), do: role
    granted = for {_function, name} <- grants(snapshot), do: name
    MapSet.new(Enum.map(Map.keys(roles) ++ permitted, &role_name(snapshot, &1)) ++ granted)
  end

  @doc "Every execute grant, as `{function, role name}`."
  @spec grants(t()) :: MapSet.t({function_ref(), String.t()})
  def grants(%__MODULE__{functions: functions} = snapshot) do
    for {function, roles} <- functions,
        role <- roles,
        into: MapSet.new(),
        do: {function, role_name(snapshot, role)}
  end

  @doc "The diagnostics, with each role as its name."
  @spec named_diagnostics(t()) :: [Diagnostic.t()]
  def named_diagnostics(%__MODULE__{diagnostics: diagnostics} = snapshot),
    do: Enum.map(diagnostics, &%{&1 | role: role_name(snapshot, &1.role)})

  @doc "The denied permissions, also those whose diagnostics are only warnings."
  @spec denied(t()) :: [Permission.t()]
  def denied(%__MODULE__{permissions: permissions}),
    do: for({_key, %Permission{status: {:denied, _}} = permission} <- permissions, do: permission)
end
