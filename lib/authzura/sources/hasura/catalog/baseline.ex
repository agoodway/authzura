defmodule Authzura.Sources.Hasura.Catalog.Baseline do
  @moduledoc false
  # The state of `hdb_catalog` read before a write.
  #
  #   * `:state` - `:no_schema` when there is no `hdb_catalog` schema, else `:ready`
  #   * `:document` - the stored metadata (`jsonb` decoded), or `nil` when there is no row
  #   * `:resource_version` - the stored version, or `:absent` when there is no row
  #   * `:catalog_versions` - the sorted `hdb_version` rows, or `nil` when
  #     there is no `hdb_version` table

  @enforce_keys [:state, :document, :resource_version]
  defstruct [:state, :document, :resource_version, catalog_versions: nil]

  @type t :: %__MODULE__{
          state: :no_schema | :ready,
          document: map() | nil,
          resource_version: pos_integer() | :absent,
          catalog_versions: [String.t()] | nil
        }
end
