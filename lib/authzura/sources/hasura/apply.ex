defmodule Authzura.Sources.Hasura.Apply do
  @schema NimbleOptions.new!(
            repo: [
              type: :atom,
              required: true,
              doc: "The repo holding `hdb_catalog` (the metadata repo)."
            ],
            data_repo: [
              type: :atom,
              required: true,
              doc: "The repo holding the tables the directory is validated against."
            ],
            source_name: [type: :string, default: "default", doc: "The source to validate."],
            dry_run: [type: :boolean, default: false, doc: "Write nothing."],
            strict: [type: :boolean, default: false, doc: "Refuse on warnings."],
            skip_actions: [
              type: :boolean,
              default: false,
              doc:
                "Ignore the directory's actions and keep the stored `actions` and `custom_types`."
            ],
            allow_denied: [type: :boolean, default: false, doc: "Write despite denies."],
            allow_unvalidated_sources: [
              type: :boolean,
              default: false,
              doc: "Write even when sources other than `:source_name` hold tables or functions."
            ],
            output: [type: {:fun, 1}, default: &IO.puts/1, doc: "Receives each output line."],
            # Test-only hook called after validation and the change summary,
            # just before the write transaction.
            before_write: [type: {:or, [{:fun, 0}, nil]}, default: nil, doc: false]
          )

  @moduledoc """
  Writes a Hasura v2 metadata directory into `hdb_catalog.hdb_metadata`
  without a Hasura server.

  `run/2` reads and normalizes the directory, reads the stored state,
  validates the result against the data repo with
  `Authzura.Sources.Hasura.check_document/2`, prints what changes, and stores
  it the way the Hasura engine does. It never calls `Mix.*`, so a release
  can run it once it has started both repos. Everything it prints goes
  through the `:output` function.

  The options match `Authzura.Sources.Hasura.load/1`: `:repo` holds
  `hdb_catalog` and `:data_repo` the tables. Both may be the same repo.

  It refuses, writing nothing, when the directory or the stored metadata holds
  something Authzura does not write, when validation reports a `deny` (unless
  `:allow_denied`), when `:strict` is set and validation reports a warning,
  or when sources other than `:source_name` hold tables or functions (unless
  `:allow_unvalidated_sources`; validation covers only `:source_name`, while
  the write replaces every source). `:allow_denied` writes rules Authzura
  refuses to enforce; a Hasura engine reading the same row still enforces
  them.

  Before deciding, it prints one line per changed top-level section and
  table, per widening and per removed grant. Widenings are reported, never
  refused, and name the change, never metadata values:

      changed section <section>
      changed table <schema.table>
      widened <role> <schema.table> <operation> new grant
      widened <role> <schema.table> <operation> filter removed
      widened <role> <schema.table> <operation> filter changed
      widened <role> <schema.table> select columns added
      widened <role> <schema.table> select aggregations allowed
      widened inherited_roles
      removed <role> <schema.table> <operation>

  The last line printed states the outcome:

      applied resource_version N
      applied resource_version N with M denied
      unchanged at resource_version N
      dry run: N tables changed (the changed sections are listed above it)
      refused: <reason> (an unreadable directory, a catalog at another
        version, an unknown source, N sources; only <name> can be validated)
      refused: M denied
      refused: W warnings
      failed: <catalog error message>
      failed: database error <Postgres error code>
      failed: database connection error
      failed: load <error kind>

  A dry run reads the stored row and compares it with the candidate. It
  takes no lock, creates no catalog and writes nothing, so it needs only
  `SELECT` on `hdb_catalog.hdb_metadata` (and nothing when there is no
  `hdb_catalog` yet).

  ## Options

  #{NimbleOptions.docs(@schema)}
  """

  alias Authzura.DiagnosticFormat
  alias Authzura.Model.Snapshot
  alias Authzura.Sources.Hasura
  alias Authzura.Sources.Hasura.Apply.{Result, Summary}
  alias Authzura.Sources.Hasura.Catalog
  alias Authzura.Sources.Hasura.Catalog.Baseline
  alias Authzura.Sources.Hasura.{Normalize, Project}
  alias Authzura.Store

  @doc "Applies the metadata directory `dir`; see the moduledoc."
  @spec run(Path.t(), keyword()) :: Result.t()
  def run(dir, opts) do
    opts = options(opts)

    case Project.read(dir, skip_actions: opts.skip_actions) do
      {:ok, candidate} -> apply_candidate(candidate, opts)
      {:error, %Project.Error{} = error} -> refuse(opts, error)
    end
  end

  @doc false
  # Applies a document `Authzura.Sources.Hasura.Project.read/2` returned.
  @spec apply_document(map(), keyword()) :: Result.t()
  def apply_document(candidate, opts), do: apply_candidate(candidate, options(opts))

  defp options(opts), do: opts |> NimbleOptions.validate!(@schema) |> Map.new()

  defp apply_candidate(candidate, opts) do
    with {:ok, baseline} <- baseline(opts),
         {:ok, document} <- normalize(candidate, baseline, opts),
         :ok <- validated_sources(document, opts),
         {:ok, diagnostics} <- validate(document, opts),
         summary = report(document, baseline, opts),
         :ok <- gate(diagnostics, summary, opts) do
      write(document, baseline, result(diagnostics, summary), opts)
    end
    |> unwrap()
  end

  defp unwrap({:error, %Result{} = result}), do: result
  defp unwrap(%Result{} = result), do: result

  defp baseline(%{repo: repo} = opts) do
    case guarded(fn -> Catalog.baseline(repo) end) do
      {:ok, %Baseline{} = baseline} -> {:ok, baseline}
      {:error, %Catalog.Error{} = error} -> {:error, refuse(opts, error)}
      {:error, {:database, kind, line}} -> {:error, finish(opts, :failed, line, kind)}
    end
  end

  # Database errors raised inside `fun` become a bounded error kind and a
  # failure line that names the Postgres error code, never the error text.
  defp guarded(fun) do
    fun.()
  rescue
    error in [DBConnection.ConnectionError, Postgrex.Error] ->
      {:error, {:database, Store.error_kind({:exception, error}), database_failure(error)}}
  end

  defp database_failure(%Postgrex.Error{postgres: %{code: code}})
       when is_atom(code) and code != nil,
       do: "failed: database error #{code}"

  defp database_failure(%Postgrex.Error{}), do: "failed: database error"
  defp database_failure(%DBConnection.ConnectionError{}), do: "failed: database connection error"

  defp normalize(candidate, %Baseline{document: stored} = baseline, opts) do
    case Normalize.document(candidate, stored) do
      {:ok, normalized} -> {:ok, carry_over(normalized, baseline, opts)}
      {:error, %Normalize.Error{} = error} -> {:error, refuse(opts, error)}
    end
  end

  defp refuse(opts, error),
    do: finish(opts, :refused, "refused: " <> Exception.message(error), error)

  # Skipped actions keep the stored `actions` and `custom_types`.
  defp carry_over(%{"__skipped_actions" => _} = document, %Baseline{document: stored}, opts) do
    kept = Map.take(stored || %{}, ["actions", "custom_types"])
    opts.output.("actions and custom_types kept from the stored metadata")

    document |> Map.delete("__skipped_actions") |> Map.merge(kept)
  end

  defp carry_over(document, _baseline, _opts), do: document

  # Validation covers `:source_name` only, and the write replaces every source.
  defp validated_sources(document, %{source_name: name} = opts) do
    case unvalidated_sources(document, name) do
      [] ->
        :ok

      others when opts.allow_unvalidated_sources ->
        Enum.each(others, &opts.output.("unvalidated source #{&1}"))

      others ->
        line = "refused: #{length(others) + 1} sources; only #{name} can be validated"
        {:error, finish(opts, :refused, line, :unvalidated_sources)}
    end
  end

  # Empty when `name` is not a source: validation then refuses the run.
  defp unvalidated_sources(document, name) do
    sources = Map.get(document, "sources", [])

    if Enum.any?(sources, &match?(%{"name" => ^name}, &1)),
      do:
        for(%{"name" => source} = entry <- sources, source != name, content?(entry), do: source),
      else: []
  end

  defp content?(source),
    do: Map.get(source, "tables", []) != [] or Map.get(source, "functions", []) != []

  defp validate(document, opts) do
    check = fn ->
      Hasura.check_document(document, data_repo: opts.data_repo, source_name: opts.source_name)
    end

    case guarded(check) do
      {:ok, %Snapshot{diagnostics: diagnostics} = snapshot} ->
        Enum.each(diagnostics, &opts.output.(DiagnosticFormat.line(&1)))
        opts.output.(DiagnosticFormat.summary(snapshot))
        {:ok, diagnostics}

      {:error, :source_not_found} ->
        message = "refused: no source named #{inspect(opts.source_name)} in the metadata"
        {:error, finish(opts, :refused, message, :source_not_found)}

      {:error, {:database, kind, line}} ->
        {:error, finish(opts, :failed, line, kind)}

      {:error, reason} ->
        kind = Store.error_kind(reason)
        {:error, finish(opts, :failed, "failed: load #{inspect(kind)}", kind)}
    end
  end

  defp report(document, %Baseline{document: stored}, opts) do
    summary = Summary.build(document, stored)
    summary |> Summary.lines() |> Enum.each(opts.output)
    summary
  end

  defp result(diagnostics, summary),
    do: %Result{
      diagnostics: diagnostics,
      changed: summary.changed,
      removed_grants: summary.removed,
      widened: summary.widened
    }

  defp gate(diagnostics, summary, opts) do
    denied = DiagnosticFormat.count(diagnostics, :deny)
    warned = DiagnosticFormat.count(diagnostics, :warning)

    cond do
      denied > 0 and not opts.allow_denied ->
        {:error, refusal(diagnostics, summary, "refused: #{denied} denied", :denied, opts)}

      opts.strict and warned > 0 ->
        {:error, refusal(diagnostics, summary, "refused: #{warned} warnings", :warnings, opts)}

      true ->
        :ok
    end
  end

  defp refusal(diagnostics, summary, line, error, opts) do
    opts.output.(line)
    %{result(diagnostics, summary) | status: :refused, error: error}
  end

  defp write(document, baseline, %Result{} = result, opts) do
    sources = for %{"name" => name} <- Map.get(document, "sources", []), do: name
    write_opts = [dry_run: opts.dry_run, sources: sources, before_write: opts.before_write]

    case guarded(fn -> Catalog.write(opts.repo, document, baseline, write_opts) end) do
      {:ok, outcome, version} ->
        conclude(%{result | resource_version: version}, outcome, opts)

      {:error, %Catalog.Error{} = error} ->
        announce(
          %{result | status: :failed, error: error},
          "failed: " <> Exception.message(error),
          opts
        )

      {:error, {:database, kind, line}} ->
        announce(%{result | status: :failed, error: kind}, line, opts)
    end
  end

  defp announce(result, line, opts) do
    opts.output.(line)
    result
  end

  defp conclude(%Result{diagnostics: diagnostics} = result, :applied, opts) do
    suffix =
      case DiagnosticFormat.count(diagnostics, :deny) do
        0 -> ""
        denied -> " with #{denied} denied"
      end

    announce(
      %{result | status: :applied},
      "applied resource_version #{result.resource_version}#{suffix}",
      opts
    )
  end

  defp conclude(result, :unchanged, opts),
    do:
      announce(
        %{result | status: :unchanged},
        "unchanged at resource_version #{result.resource_version}",
        opts
      )

  defp conclude(%Result{changed: %{tables: tables}} = result, :would_apply, opts),
    do: announce(%{result | status: :dry_run}, "dry run: #{length(tables)} tables changed", opts)

  defp finish(opts, status, line, error),
    do: announce(%Result{status: status, error: error}, line, opts)
end
