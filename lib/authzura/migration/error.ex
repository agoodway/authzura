defmodule Authzura.Migration.Error do
  @moduledoc """
  A metadata migration step that was refused. The migration's transaction
  rolls back, so nothing is written.

  `:kind` is one of:

    * `:no_transaction` - the migration runs outside a transaction
      (`@disable_ddl_transaction true`)
    * `:isolation` - a native migration runs in a transaction that is not
      `READ COMMITTED`
    * `:would_drop_policy` - rollback would remove native policy or audit history
    * `:mismatch` - the stored value at an address is not the step's checked
      side (`from:` on up, `to:` on down), or an object the address names is
      stored more than once
    * `:has_dependents` - a drop would leave permissions, relationships,
      tables or functions behind
    * `:missing_parent` - the table, function or source an address sits under
      is not stored (also when there is no metadata row)
    * `:invalid_step` - a step is malformed
    * `:invalid_value` - a value, or the stored document, does not normalize,
      or the database refused a native step; the message then names the
      PostgreSQL condition
    * `:unvalidated_source` - a step addresses a source other than the
      configured `:metadata_source`
    * `:unvalidated_sources` - another source holds tables or functions
    * `:source_not_found` - the configured source is not in the result
    * `:denied` - validation reports a `deny`
    * `:validation` - the result could not be validated
    * `:catalog` - the catalog read or write was refused
    * `:not_equivalent` - the Hasura and native rules differ, or a side could
      not be loaded for the comparison

  The message names addresses and diagnostics, never metadata values.
  """

  @type kind ::
          :no_transaction
          | :isolation
          | :would_drop_policy
          | :mismatch
          | :has_dependents
          | :missing_parent
          | :invalid_step
          | :invalid_value
          | :unvalidated_source
          | :unvalidated_sources
          | :source_not_found
          | :denied
          | :validation
          | :catalog
          | :not_equivalent

  @type t :: %__MODULE__{kind: kind(), message: String.t()}

  defexception [:kind, :message]
end
