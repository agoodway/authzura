defmodule Authzura.Sources.Hasura.Catalog.Error do
  @moduledoc """
  Why a catalog read or write was refused.

    * `:partial_catalog` - `hdb_catalog` has no `hdb_metadata` table, but holds other
      catalog objects or host objects with their names
    * `:foreign_catalog_version` - `hdb_version` holds a version other than
      the expected one, or changed after the baseline was read
    * `:multiple_rows` - `hdb_metadata` holds more than one row
    * `:unexpected_row_id` - the one `hdb_metadata` row has an id other than 1
    * `:version_conflict` - another writer changed the row after the baseline was read
    * `:concurrent_bootstrap` - another writer created the catalog, or an
      object under one of its names, after the baseline found none
    * `:bootstrap_privilege` - the metadata repo's role cannot create the
      catalog
    * `:locked` - another writer held the `hdb_metadata` table or row lock past the
      lock timeout
    * `:content_conflict` - the row kept its version but its text changed after
      the baseline was read
    * `:not_written` - the write returned a version other than the next one, so
      the row did not take it
    * `:repeated_key` - the stored document holds an object with a key more
      than once; `:actual` names where
    * `:null_character` - the stored document holds `\\u0000`; `:actual` names where
    * `:inexact_document` - the stored document does not read back as it is
      stored, for example a number with more digits than a float holds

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
          | :content_conflict
          | :not_written
          | :repeated_key
          | :null_character
          | :inexact_document
  @type t :: %__MODULE__{
          kind: kind(),
          expected: integer() | String.t() | :absent | nil,
          actual: integer() | String.t() | :absent | nil
        }

  @impl true
  def message(%__MODULE__{kind: :partial_catalog}),
    do:
      "hdb_catalog has no hdb_metadata table but holds other objects with the catalog's names; " <>
        "restore the table if it was dropped; drop or rename only objects that are your own, " <>
        "never Hasura's"

  def message(%__MODULE__{kind: :foreign_catalog_version, expected: expected, actual: actual}),
    do: "hdb_catalog belongs to another engine version (expected #{expected}, found #{actual})"

  def message(%__MODULE__{kind: :multiple_rows, actual: actual}),
    do: "hdb_metadata holds #{actual} rows, expected at most one"

  def message(%__MODULE__{kind: :unexpected_row_id, actual: actual}),
    do: "hdb_metadata holds a row with id #{actual}, expected id 1"

  def message(%__MODULE__{kind: :concurrent_bootstrap}),
    do: "another writer created hdb_catalog, or an object in it, at the same time; run again"

  def message(%__MODULE__{kind: :bootstrap_privilege}),
    do:
      "the metadata repo's role cannot create the hdb_catalog schema, the objects in it or the " <>
        "pgcrypto extension; run once with a role that can, or have the database owner create an " <>
        "empty hdb_catalog schema (and pgcrypto before PostgreSQL 13) and grant the role USAGE " <>
        "and CREATE on the schema"

  def message(%__MODULE__{kind: :locked}),
    do: "the metadata row is locked by another writer; run again"

  def message(%__MODULE__{kind: :content_conflict}),
    do: "hdb_metadata changed since it was read (same resource_version, other content)"

  def message(%__MODULE__{kind: :not_written, expected: expected, actual: actual}),
    do:
      "hdb_metadata did not take the write (resource_version was #{inspect(expected)}, " <>
        "the write returned #{inspect(actual)}); a trigger or rule on the table may change it"

  def message(%__MODULE__{kind: :repeated_key, actual: place}),
    do:
      "the stored metadata holds a key more than once at #{place}; PostgreSQL and Hasura read " <>
        "different values of it. Repair the row by hand so each key appears once"

  def message(%__MODULE__{kind: :null_character, actual: place}),
    do:
      "the stored metadata holds a \\u0000 character at #{place}, which PostgreSQL cannot store " <>
        "as jsonb. Repair the row by hand"

  def message(%__MODULE__{kind: :inexact_document}),
    do:
      "the stored metadata does not read back exactly as it is stored (a number with more " <>
        "digits than a float holds, or text that is not JSON), so writing it would change it. " <>
        "Repair the row by hand"

  def message(%__MODULE__{kind: :version_conflict, expected: expected, actual: actual}),
    do:
      "hdb_metadata changed since it was read (expected resource_version #{inspect(expected)}, found #{inspect(actual)})"
end
