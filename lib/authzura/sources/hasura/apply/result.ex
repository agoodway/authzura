defmodule Authzura.Sources.Hasura.Apply.Result do
  @moduledoc """
  The outcome of `Authzura.Sources.Hasura.Apply.run/2`.

    * `:status` - `:applied`, `:unchanged`, `:dry_run` (a write that would
      happen), `:refused` (nothing was written because of the metadata or its
      validation) or `:failed` (the load or the write itself failed)
    * `:resource_version` - the version stored (for `:dry_run`, the version a
      write would store; for `:unchanged`, the stored one), or `nil` when no
      write was reached
    * `:diagnostics` - what validation reported, in `authzura.check`'s terms
    * `:changed` - the top-level sections and `schema.table` entries whose
      normalized JSON differs from the stored document
    * `:removed_grants` - `{role, "schema.table", operation}` for every grant
      the stored document has and the new one drops
    * `:widened` - each way the new document grants more than the stored
      one: `{role, "schema.table", operation, kind}` with `kind` one of
      `:new_grant`, `:filter_removed`, `:filter_changed`, `:columns_added`
      and `:aggregations_allowed`, or `:inherited_roles` when the inherited
      roles changed
    * `:error` - the bounded error behind a `:refused` or `:failed` status,
      never metadata contents
  """

  alias Authzura.Model.{Diagnostic, Permission}
  alias Authzura.Sources.Hasura.{Catalog, Normalize, Project}
  alias Authzura.Store

  defstruct status: nil,
            resource_version: nil,
            diagnostics: [],
            changed: %{sections: [], tables: []},
            removed_grants: [],
            widened: [],
            error: nil

  @type status :: :applied | :unchanged | :dry_run | :refused | :failed

  @typedoc """
  Why a run was refused or failed: the directory could not be read
  (`Project.Error`) or normalized (`Normalize.Error`), the catalog refused the
  read or the write (`Catalog.Error`), validation reported denies or (with
  `:strict`) warnings, the source is missing, other sources hold tables or
  functions that cannot be validated, the host manages metadata in migrations
  (`:managed_by_migrations`), or a database failure's bounded kind.
  """
  @type error ::
          Project.Error.t()
          | Normalize.Error.t()
          | Catalog.Error.t()
          | :denied
          | :warnings
          | :source_not_found
          | :unvalidated_sources
          | :managed_by_migrations
          | Store.error_kind()

  @type widening ::
          {String.t(), String.t(), Permission.operation(),
           :new_grant | :filter_removed | :filter_changed | :columns_added | :aggregations_allowed}
          | :inherited_roles

  @type t :: %__MODULE__{
          status: status(),
          resource_version: pos_integer() | nil,
          diagnostics: [Diagnostic.t()],
          changed: %{sections: [String.t()], tables: [String.t()]},
          removed_grants: [{String.t(), String.t(), Permission.operation()}],
          widened: [widening()],
          error: error() | nil
        }

  @doc "`0` for a result that is not a refusal or failure, else `1`."
  @spec exit_code(t()) :: 0 | 1
  def exit_code(%__MODULE__{status: status}) when status in [:applied, :unchanged, :dry_run],
    do: 0

  def exit_code(%__MODULE__{}), do: 1
end
