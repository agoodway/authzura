defmodule Authzura.Sources.Hasura.Catalog.Error do
  @moduledoc """
  Why a catalog read or write was refused.

    * `:partial_catalog` - `hdb_catalog` exists without `hdb_metadata`
    * `:foreign_catalog_version` - `hdb_version` holds a version other than
      the expected one, or changed after the baseline was read
    * `:multiple_rows` - `hdb_metadata` holds more than one row
    * `:unexpected_row_id` - the one `hdb_metadata` row has an id other than 1
    * `:version_conflict` - another writer changed the row after the baseline was read
    * `:concurrent_bootstrap` - another writer created `hdb_catalog` after the
      baseline found none
    * `:bootstrap_privilege` - the metadata repo's role cannot create the
      catalog
    * `:locked` - another writer held the `hdb_metadata` row lock past the
      lock timeout

  `:expected` and `:actual` carry the values that disagreed (versions, row
  counts, row ids).
  """

  defexception [:kind, :expected, :actual]

  @type kind ::
          :partial_catalog
          | :foreign_catalog_version
          | :version_conflict
          | :multiple_rows
          | :unexpected_row_id
          | :concurrent_bootstrap
          | :bootstrap_privilege
          | :locked
  @type t :: %__MODULE__{
          kind: kind(),
          expected: integer() | String.t() | :absent | nil,
          actual: integer() | String.t() | :absent | nil
        }

  @impl true
  def message(%__MODULE__{kind: :partial_catalog}),
    do: "hdb_catalog exists but has no hdb_metadata table"

  def message(%__MODULE__{kind: :foreign_catalog_version, expected: expected, actual: actual}),
    do: "hdb_catalog belongs to another engine version (expected #{expected}, found #{actual})"

  def message(%__MODULE__{kind: :multiple_rows, actual: actual}),
    do: "hdb_metadata holds #{actual} rows, expected at most one"

  def message(%__MODULE__{kind: :unexpected_row_id, actual: actual}),
    do: "hdb_metadata holds a row with id #{actual}, expected id 1"

  def message(%__MODULE__{kind: :concurrent_bootstrap}),
    do: "another writer created hdb_catalog at the same time; run again"

  def message(%__MODULE__{kind: :bootstrap_privilege}),
    do:
      "the metadata repo's role cannot create the hdb_catalog schema or the pgcrypto extension; " <>
        "create them as the database owner, or run once with a role that can"

  def message(%__MODULE__{kind: :locked}),
    do: "the metadata row is locked by another writer; run again"

  def message(%__MODULE__{kind: :version_conflict, expected: expected, actual: actual}),
    do:
      "hdb_metadata changed since it was read (expected resource_version #{inspect(expected)}, found #{inspect(actual)})"
end
