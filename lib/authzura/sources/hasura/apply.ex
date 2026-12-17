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
            source_name: [
              type: :string,
              default: Authzura.Sources.Hasura.default_source(),
              doc: "The source to validate."
            ],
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
            metadata: [
              type: :any,
              default: nil,
              doc:
                "The host's `config :authzura, :metadata` value, read by the caller. " <>
                  "`:migrations` refuses: migration-made metadata is never overwritten from YAML."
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

  It refuses first, before reading the directory, when `:metadata` is
  `:migrations` (the host sets `config :authzura, metadata: :migrations`):
  migration-made metadata is never overwritten from YAML. The result is
  `:refused` with the error `:managed_by_migrations`.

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
      refused: metadata is managed by migrations (config :authzura, metadata: :migrations)
      refused: M denied
      refused: W warnings
      failed: <catalog error message>
      failed: database error <Postgres error code>
      failed: database connection error
      failed: load <error kind>

  A dry run reads the stored row and compares it with the candidate. It
  takes no lock, creates no catalog and writes nothing, so it needs only
  `USAGE` on the `hdb_catalog` schema and `SELECT` on its `hdb_metadata` and
  `hdb_version`: only `USAGE` when the schema exists without the catalog, and
  nothing when there is no `hdb_catalog` yet. It applies the same refusals as
  a run that writes (a denied rule, and a warning with `:strict`), so pass
  `:allow_denied` to read the changes past a denial.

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

    with :ok <- unmanaged(opts),
         {:ok, candidate} <- read(dir, opts) do
      apply_candidate(candidate, opts)
    else
      {:error, %Result{} = result} -> result
    end
  end

  defp read(dir, opts) do
    case Project.read(dir, skip_actions: opts.skip_actions) do
      {:ok, candidate} -> {:ok, candidate}
      {:error, %Project.Error{} = error} -> {:error, refuse(opts, error)}
    end
  end

  @doc false
  # Applies a document `Authzura.Sources.Hasura.Project.read/2` returned.
  @spec apply_document(map(), keyword()) :: Result.t()
  def apply_document(candidate, opts), do: apply_candidate(candidate, options(opts))

  defp options(opts), do: opts |> NimbleOptions.validate!(@schema) |> Map.new()

  @doc false
  # The load stages every caller shares: the stored baseline, the normalized
  # candidate, the single validated source and validation. Diagnostics go
  # through `:output`. `{:error, :reported}` means a refusal or failure whose
  # line `:output` already received.
  @spec prepare(map(), keyword()) ::
          {:ok,
           %{
             baseline: Baseline.t(),
             document: map(),
             diagnostics: [Authzura.Model.Diagnostic.t()]
           }}
          | {:error, :reported}
  def prepare(candidate, opts) do
    case load(candidate, options(opts)) do
      {:ok, prepared} -> {:ok, prepared}
      {:error, %Result{}} -> {:error, :reported}
    end
  end

  defp load(candidate, opts) do
    with :ok <- unmanaged(opts),
         {:ok, baseline} <- baseline(opts),
         {:ok, document} <- normalize(candidate, baseline, opts),
         :ok <- validated_sources(document, opts),
         {:ok, diagnostics} <- validate(document, opts) do
      {:ok, %{baseline: baseline, document: document, diagnostics: diagnostics}}
    end
  end

  defp apply_candidate(candidate, opts) do
    with {:ok, %{baseline: baseline, document: document, diagnostics: diagnostics}} <-
           load(candidate, opts),
         summary = report(document, baseline, opts),
         :ok <- gate(diagnostics, summary, opts) do
      write(document, baseline, result(diagnostics, summary), opts)
    else
      {:error, %Result{} = result} -> result
    end
  end

  # A project whose metadata lives in migrations never takes a directory.
  defp unmanaged(%{metadata: :migrations} = opts) do
    line = "refused: metadata is managed by migrations (config :authzura, metadata: :migrations)"
    {:error, finish(opts, :refused, line, :managed_by_migrations)}
  end

  defp unmanaged(_opts), do: :ok

  defp baseline(%{repo: repo} = opts) do
    case guarded(fn -> Catalog.baseline(repo) end) do
      {:ok, %Baseline{} = baseline} -> {:ok, baseline}
      {:error, %Catalog.Error{} = error} -> {:error, refuse(opts, error)}
      {:error, {:database, kind, line}} -> {:error, finish(opts, :failed, line, kind)}
    end
  end

  @doc false
  # Database errors raised inside `fun` become a bounded error kind and a
  # failure line that names the Postgres error code, never the error text.
  @spec guarded((-> result)) :: result | {:error, {:database, Store.error_kind(), String.t()}}
        when result: term()
  def guarded(fun) do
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

  @doc false
  # The sources other than `name` that hold tables or functions. Empty when
  # `name` is not a source: validation then refuses the run.
  @spec unvalidated_sources(map(), String.t()) :: [String.t()]
  def unvalidated_sources(document, name) do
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
      validate_document(document, data_repo: opts.data_repo, source_name: opts.source_name)
    end

    case guarded(check) do
      {:ok, %Snapshot{diagnostics: diagnostics} = snapshot} ->
        DiagnosticFormat.report(snapshot, opts.output)
        {:ok, diagnostics}

      {:error, :source_not_found, message} ->
        {:error, finish(opts, :refused, "refused: " <> message, :source_not_found)}

      {:error, kind, message} ->
        {:error, finish(opts, :failed, "failed: " <> message, kind)}

      {:error, {:database, kind, line}} ->
        {:error, finish(opts, :failed, line, kind)}
    end
  end

  @doc false
  # Validates `document` with `Authzura.Sources.Hasura.check_document/2`
  # (`check_opts` are its options). An error is `:source_not_found` or the
  # bounded kind of the load error, with a message naming it.
  @spec validate_document(map(), keyword()) ::
          {:ok, Snapshot.t()} | {:error, :source_not_found | Store.error_kind(), String.t()}
  def validate_document(document, check_opts) do
    case Hasura.check_document(document, check_opts) do
      {:ok, %Snapshot{} = snapshot} ->
        {:ok, snapshot}

      {:error, :source_not_found} ->
        name = Keyword.get(check_opts, :source_name, Hasura.default_source())
        {:error, :source_not_found, "no source named #{inspect(name)} in the metadata"}

      {:error, reason} ->
        kind = Store.error_kind(reason)
        {:error, kind, "load #{inspect(kind)}"}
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
    warned = DiagnosticFormat.count(diagnostics, :warning)

    case DiagnosticFormat.denied(diagnostics) do
      {:denied, line} when not opts.allow_denied ->
        {:error, refusal(diagnostics, summary, "refused: " <> line, :denied, opts)}

      _allowed when opts.strict and warned > 0 ->
        {:error, refusal(diagnostics, summary, "refused: #{warned} warnings", :warnings, opts)}

      _allowed ->
        :ok
    end
  end

  defp refusal(diagnostics, summary, line, error, opts) do
    opts.output.(line)
    %{result(diagnostics, summary) | status: :refused, error: error}
  end

  defp write(document, baseline, %Result{} = result, opts) do
    write_opts = [dry_run: opts.dry_run, before_write: opts.before_write]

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
      case DiagnosticFormat.denied(diagnostics) do
        :ok -> ""
        {:denied, line} -> " with " <> line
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
