defmodule Authzura.Model.RoleOverlay do
  @moduledoc "A tenant role's effective permissions, tied to one system generation."

  alias Authzura.Model.{Diagnostic, Permission, Table}

  @enforce_keys [:role_id, :tenant, :base_id, :base_name, :version]
  defstruct @enforce_keys ++ [system_seq: nil, permissions: %{}, diagnostics: []]

  @type t :: %__MODULE__{
          role_id: String.t(),
          tenant: String.t(),
          base_id: String.t(),
          base_name: String.t(),
          version: term(),
          system_seq: pos_integer() | nil,
          permissions: %{
            {String.t(), Table.table_ref(), Permission.operation()} => Permission.t()
          },
          diagnostics: [Diagnostic.t()]
        }
end
