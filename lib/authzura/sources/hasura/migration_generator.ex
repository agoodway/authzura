defmodule Authzura.Sources.Hasura.MigrationGenerator do
  @moduledoc false
  # The database side of `mix authzura.gen.metadata_migration`. It validates
  # the stored document once with `Apply.validate_document/2`
  # and takes from that snapshot what a drop needs:
  #
  #   * the table each relationship resolves to (`snapshot.tables`, resolved
  #     from the metadata and the database's foreign keys), so
  #     `Transition.Generate` drops the relationships that point at a dropped
  #     table;
  #   * the permissions that deny before the drop, so only the permissions the
  #     drop breaks are reported.
  #
  # Without `drop?` it reads nothing from the database.

  alias Authzura.Model.{Diagnostic, Relationship, Snapshot}
  alias Authzura.Sources.Hasura.{Apply, Normalize, Transition}
  alias Authzura.Sources.Hasura.Normalize.{Parse, Sections}
  alias Authzura.Sources.Hasura.Transition.{Baseline, Generate}
  alias Authzura.Store

  @doc """
  The steps for `addresses` against the stored `document` (nil when nothing
  is stored), and the permissions left behind that validated before the
  steps and no longer do once they apply: a filter or column list that
  traverses a dropped relationship, or an `_exists` on a dropped table.

  `{:error, :refused, message}` is a refusal; `{:error, kind, message}` is a
  validation failure of the bounded `kind`, as `Apply.validate_document/2`
  states it.
  """
  @spec steps(module(), map() | nil, [Transition.address()], boolean(), String.t()) ::
          {:ok, [Transition.step()], [Transition.address()]}
          | {:error, :refused | Store.error_kind(), String.t()}
  def steps(repo, document, addresses, drop?, source) do
    with :ok <- well_formed(document), do: steps_for(repo, document, addresses, drop?, source)
  end

  # A document holding a section the migrations refuse (an event trigger, for
  # one) is refused before any step is generated, so its values never reach
  # the screen or a file. The error names the place, never a value.
  defp well_formed(document) do
    with {:error, %Normalize.Error{} = error} <- check_document(document),
         do:
           {:error, :refused,
            "the stored metadata is not well formed: #{Exception.message(error)}"}
  end

  defp check_document(document) do
    with :ok <- Baseline.check_shape(document), do: check_sections(document)
  end

  defp check_sections(document) do
    case Parse.run(fn -> Sections.check!(document, :stored) end) do
      {:ok, :ok} -> :ok
      {:error, %Normalize.Error{} = error} -> {:error, %{error | side: :stored}}
    end
  end

  defp steps_for(_repo, document, addresses, false, _source) do
    with {:ok, steps} <- generate(document, addresses, []), do: {:ok, steps, []}
  end

  defp steps_for(repo, document, addresses, true, source) do
    with {:ok, before} <- snapshot(repo, document, source),
         {:ok, steps} <-
           generate(document, addresses, drop: true, targets: targets(before, source)),
         {:ok, broken} <- broken(repo, document, steps, before, source) do
      {:ok, steps, broken}
    end
  end

  defp generate(document, addresses, opts) do
    case Generate.steps(document, addresses, opts) do
      {:ok, steps} -> {:ok, steps}
      {:error, message} -> {:error, :refused, message}
    end
  end

  # nil when there is nothing to validate: no document, or no such source.
  defp snapshot(_repo, nil, _source), do: {:ok, nil}

  defp snapshot(repo, document, source) do
    case Apply.validate_document(document, data_repo: repo, source_name: source) do
      {:ok, %Snapshot{} = snapshot} -> {:ok, snapshot}
      {:error, :source_not_found, _message} -> {:ok, nil}
      {:error, _kind, _message} = error -> error
    end
  end

  defp targets(nil, _source), do: %{}

  defp targets(%Snapshot{tables: tables}, source) do
    for {ref, table} <- tables,
        {name, %Relationship{kind: kind, target: target}} <- table.relationships,
        into: %{},
        do: {{:relationship, source, ref, kind, name}, target}
  end

  defp broken(_repo, _document, _steps, nil, _source), do: {:ok, []}

  defp broken(repo, document, steps, before, source) do
    with {:ok, after_document} <- Transition.apply_steps(document, steps, :up),
         {:ok, later} <- snapshot(repo, after_document, source) do
      {:ok, denied(later, source) -- denied(before, source)}
    else
      # A step list that does not apply breaks nothing yet; the migration
      # itself refuses it.
      {:error, %Transition.Error{}} -> {:ok, []}
      {:error, _kind, _message} = error -> error
    end
  end

  defp denied(nil, _source), do: []

  defp denied(%Snapshot{diagnostics: diagnostics}, source) do
    for %Diagnostic{severity: :deny, role: role, table: table, operation: operation} <-
          diagnostics,
        is_binary(role) and not is_nil(table) and not is_nil(operation),
        uniq: true,
        do: {:permission, source, table, operation, role}
  end
end
