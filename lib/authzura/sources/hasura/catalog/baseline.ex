defmodule Authzura.Sources.Hasura.Catalog.Baseline do
  @moduledoc false
  # The state of `hdb_catalog` read before a write.
  #
  #   * `:state` - `:no_schema` when there is no `hdb_catalog` schema, `:empty_schema`
  #     when the schema holds none of the catalog's objects (it may hold
  #     others), else `:ready`
  #   * `:document` - the stored metadata (`jsonb` decoded), or `nil` when there is no row
  #   * `:resource_version` - the stored version, or `:absent` when there is no row
  #   * `:digest` - the `md5` of the stored text, read with the document, or `nil`
  #     when there is no row
  #   * `:catalog_versions` - the sorted `hdb_version` rows, or `nil` when
  #     there is no `hdb_version` table

  @enforce_keys [:state, :document, :resource_version]
  defstruct [:state, :document, :resource_version, :digest, catalog_versions: nil]

  @type t :: %__MODULE__{
          state: :no_schema | :empty_schema | :ready,
          document: map() | nil,
          resource_version: pos_integer() | :absent,
          digest: String.t() | nil,
          catalog_versions: [String.t()] | nil
        }
end
