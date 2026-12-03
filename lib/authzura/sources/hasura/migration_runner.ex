defmodule Authzura.Sources.Hasura.MigrationRunner do
  @moduledoc false
  # The database side of `Authzura.Migration`. `run/4` edits the stored
  # metadata row inside the running migration's transaction:
  #
  #   1. refuse outside a transaction (`@disable_ddl_transaction`);
  #   2. read the catalog state (`Catalog.baseline/1`);
  #   3. compare each step's checked side (`from` on up, `to` on down) with the
  #      stored value at its address, both normalized;
  #   4. apply the steps (`Transition.apply_steps/3`);
  #   5. on up, store each addressed value in its normalized form; on down,
  #      keep each restored value exactly as the step states it. Every other
  #      object stays exactly as stored;
  #   6. refuse when another source holds tables or functions;
  #   7. validate a separately normalized copy on the migration's connection
  #      and refuse on any `deny`;
  #   8. write with `Catalog.write/4`, keeping the migration's `lock_timeout`.
  #
  # `run_baseline/3` is the baseline's path: the steps replay literally (no
  # normalizing of the result), and the stored row is compared with the result
  # instead of being edited.
  #
  # `source` is the one source steps address and validation covers; the
  # caller resolves it (`source_name/0`). Validation warnings and the
  # baseline's "already matches" line go through `Logger`, as Ecto's own
  # migration output does.
  #
  # Any refusal raises `Authzura.Migration.Error`, which rolls the migration
  # back; Postgres errors propagate and do the same.

  require Logger

  alias Authzura.DiagnosticFormat
  alias Authzura.Migration.Error
  alias Authzura.Model.Snapshot
  alias Authzura.Sources.Hasura
  alias Authzura.Sources.Hasura.{Apply, Catalog, Normalize, Transition}
  alias Authzura.Sources.Hasura.Apply.Summary
  alias Authzura.Sources.Hasura.Catalog.Baseline
  alias Authzura.Sources.Hasura.Transition.Baseline, as: BaselineSteps
  alias Authzura.Util

  # The source value Hasura v2 stores, with its default settings, when it
  # boots on a database with no catalog: `default` with no tables
  # (`initialize`, `server/src-lib/Hasura/Server/Migrate.hs`). The pool
  # settings and the other connection values are its server defaults; a
  # server started with other values seeds a source this does not match.
  @seeded_source %{
    "kind" => "postgres",
    "configuration" => %{
      "connection_info" => %{
        "database_url" => %{"from_env" => "HASURA_GRAPHQL_DATABASE_URL"},
        "isolation_level" => "read-committed",
        "pool_settings" => %{
          "connection_lifetime" => 600,
          "idle_timeout" => 180,
          "max_connections" => 50,
          "retries" => 1
        },
        "use_prepared_statements" => true
      }
    }
  }

  @doc "The configured source: `config :authzura, metadata_source:` (default `\"default\"`)."
  @spec source_name() :: String.t()
  def source_name, do: Application.get_env(:authzura, :metadata_source, Hasura.default_source())

  @doc """
  Runs `steps` in `direction` against `repo`'s stored metadata, validating
  `source`; see the module comments.
  """
  @spec run(module(), [Transition.step()], :up | :down, String.t()) :: :ok
  def run(repo, steps, direction, source)
      when direction in [:up, :down] and is_list(steps) and is_binary(source) do
    case run_steps(repo, steps, direction, source) do
      :ok -> :ok
      {:error, %Error{} = error} -> raise error
    end
  end

  @doc """
  Lands the baseline `steps` (creation steps replayed from an empty document,
  never normalized again) against `repo`'s stored metadata, validating
  `source`:

    * a stored row equal to the result writes nothing and logs so;
    * no row, or no `hdb_catalog`, validates the result and writes it, which
      bootstraps the catalog;
    * a row with no tables, functions or other sections, whose every source
      is the baseline's source of the same name or the `default` source
      Hasura seeds on an empty database, is written over the same way;
    * any other stored document is refused, naming the first differing
      address.
  """
  @spec run_baseline(module(), [Transition.step()], String.t()) :: :ok
  def run_baseline(repo, steps, source) when is_list(steps) and is_binary(source) do
    case land_baseline(repo, steps, source) do
      :ok -> :ok
      {:error, %Error{} = error} -> raise error
    end
  end

  defp land_baseline(repo, steps, source) do
    with :ok <- in_transaction(repo.in_transaction?()),
         {:ok, %Baseline{document: stored} = baseline} <- baseline(repo),
         {:ok, result} <- steps |> Transition.replay() |> transitioned() do
      settle_baseline(stored, result, {repo, baseline, steps, source})
    end
  end

  defp settle_baseline(stored, result, _context) when stored == result do
    Logger.info("metadata already matches the baseline")
  end

  defp settle_baseline(nil, result, {repo, baseline, steps, source}),
    do: create_baseline(repo, result, baseline, steps, source)

  defp settle_baseline(stored, result, {repo, baseline, steps, source}) do
    if fresh?(stored, result),
      do: create_baseline(repo, result, baseline, steps, source),
      else: refuse_baseline(stored, result)
  end

  # A stored row the baseline writes over as if there were none: as stored,
  # it holds only `version` and `sources`, each source only the keys a
  # source with no tables or functions has (so normalizing drops nothing);
  # after normalization no source holds a table or a function, and each
  # source is the baseline's source of the same name or the one Hasura seeds.
  defp fresh?(stored, result) do
    with true <- empty_shape?(stored),
         {:ok, normalized} <- Normalize.document(stored, stored),
         {:ok, expected} <- Normalize.document(result, stored) do
      Map.delete(normalized, "sources") == Map.delete(Transition.empty(), "sources") and
        Enum.all?(values(normalized), &fresh_source?(&1, expected))
    else
      false -> false
      {:error, %Normalize.Error{}} -> false
    end
  end

  @source_keys ["name", "kind", "configuration", "tables"]

  defp empty_shape?(%{"sources" => sources} = stored) when is_list(sources),
    do: Map.keys(stored) -- ["version", "sources"] == [] and Enum.all?(sources, &source_shape?/1)

  defp empty_shape?(_stored), do: false

  defp source_shape?(%{"functions" => []} = source),
    do: source |> Map.delete("functions") |> source_shape?()

  defp source_shape?(%{} = source), do: Map.keys(source) -- @source_keys == []
  defp source_shape?(_source), do: false

  defp fresh_source?({{:source, name} = address, [to: value]}, expected),
    do:
      value == Transition.get(expected, address) or
        (name == Hasura.default_source() and value == @seeded_source)

  defp fresh_source?(_table_or_function, _expected), do: false

  # The baseline creates every source it holds; steps below a source stay
  # inside the validated one.
  defp create_baseline(repo, result, baseline, steps, source) do
    below_sources = Enum.reject(steps, &match?({{:source, _name}, _opts}, &1))

    with :ok <- addressed_sources(below_sources, source),
         :ok <- single_source(result, source),
         :ok <- validate(repo, result, nil, source) do
      write(repo, result, baseline)
    end
  end

  defp refuse_baseline(stored, result) do
    refuse(
      :mismatch,
      "the stored metadata differs from the baseline at #{first_difference(stored, result)}; " <>
        "a baseline applies only to a database with no metadata or metadata equal to it"
    )
  end

  # The first address, in baseline order, whose value differs; then a stored
  # object the baseline lacks; then a top-level section outside the addresses.
  defp first_difference(stored, result) do
    stored_values = values(stored)
    result_values = values(result)
    stored_map = Map.new(stored_values)
    result_map = Map.new(result_values)

    differing =
      Enum.find(result_values, fn {address, value} -> stored_map[address] != value end) ||
        Enum.find(stored_values, fn {address, _value} -> not is_map_key(result_map, address) end)

    case differing do
      {address, _value} -> Transition.label(address)
      nil -> section_difference(stored, result)
    end
  end

  defp values(document) do
    for {address, opts} <- BaselineSteps.steps(document),
        do: {address, Keyword.delete(opts, :from)}
  end

  defp section_difference(stored, result) do
    case Summary.changed(result, stored) do
      %{sections: [section | _rest]} -> "its #{section} section"
      %{sections: []} -> "the order of its objects"
    end
  end

  defp run_steps(repo, [], _direction, _source), do: in_transaction(repo.in_transaction?())

  defp run_steps(repo, steps, direction, source) do
    with :ok <- in_transaction(repo.in_transaction?()),
         {:ok, %Baseline{document: stored} = baseline} <- baseline(repo),
         :ok <- addressed_sources(steps, source),
         {:ok, result} <- transition(stored, steps, direction),
         {:ok, result} <- settle(result, stored, steps, direction),
         :ok <- single_source(result, source),
         :ok <- validate(repo, result, stored, source) do
      write(repo, result, baseline)
    end
  end

  defp in_transaction(true), do: :ok

  defp in_transaction(false),
    do:
      refuse(
        :no_transaction,
        "metadata steps run inside the migration's transaction; remove @disable_ddl_transaction"
      )

  defp baseline(repo) do
    case Catalog.baseline(repo) do
      {:ok, %Baseline{} = baseline} -> {:ok, baseline}
      {:error, %Catalog.Error{} = error} -> refuse(:catalog, Exception.message(error))
    end
  end

  defp addressed_sources(steps, source) do
    case Enum.find(steps, &other_source?(&1, source)) do
      nil ->
        :ok

      {address, _opts} ->
        refuse(
          :unvalidated_source,
          "#{Transition.label(address)} is outside source #{source}, the only one a migration validates"
        )
    end
  end

  defp other_source?({address, _opts}, source)
       when is_tuple(address) and tuple_size(address) >= 2 and is_binary(elem(address, 1)),
       do: elem(address, 1) != source

  defp other_source?(_step, _source), do: false

  # Steps 3 and 4, one step at a time so each checked side is compared with
  # the document the earlier steps left.
  defp transition(stored, steps, direction) do
    Util.reduce_ok(
      ordered(steps, direction),
      stored || Transition.empty(),
      &apply_step(&2, &1, direction, stored)
    )
  end

  defp ordered(steps, :up), do: steps
  defp ordered(steps, :down), do: Enum.reverse(steps)

  defp apply_step(document, step, direction, stored) do
    with {:ok, step} <- matched(document, step, checked(direction), stored) do
      document |> Transition.apply_steps([step], direction) |> transitioned()
    end
  end

  defp checked(:up), do: :from
  defp checked(:down), do: :to

  # A checked side that normalizes to the stored value at its address takes
  # the stored value, so `Transition`'s exact check passes. A step with no
  # checked side, nothing stored at its address, or a checked side that is
  # not a value is left for `Transition` to accept or refuse.
  defp matched(document, {address, opts} = step, key, stored) when is_list(opts) do
    with {:ok, checked} <- Keyword.fetch(opts, key),
         {:ok, current} <- Transition.fetch(document, address) do
      match_stored(document, step, key, {checked, current}, stored)
    else
      :error -> {:ok, step}
    end
  end

  defp matched(_document, step, _key, _stored), do: {:ok, step}

  defp match_stored(_document, step, _key, {checked, current}, _stored) when checked == current,
    do: {:ok, step}

  defp match_stored(document, {address, opts} = step, key, {checked, current}, stored)
       when is_map(checked) do
    case same_normalized?(document, address, checked, current, stored) do
      {:ok, true} -> {:ok, {address, Keyword.put(opts, key, current)}}
      {:ok, false} -> {:ok, step}
      {:error, %Error{}} = error -> error
    end
  end

  defp match_stored(_document, step, _key, {_checked, _current}, _stored), do: {:ok, step}

  defp same_normalized?(document, address, checked, current, stored) do
    case Transition.apply_steps(document, [{address, from: current, to: checked}], :up) do
      {:ok, edited} ->
        with {:ok, left} <- normalized_at(document, address, stored),
             {:ok, right} <- normalized_at(edited, address, stored),
             do: {:ok, left == right}

      {:error, %Transition.Error{}} ->
        {:ok, false}
    end
  end

  defp normalized_at(document, address, stored) do
    with {:ok, normalized} <- normalize(document, stored),
         do: {:ok, Transition.get(normalized, address)}
  end

  # Step 5: on up, each addressed value takes its form in a normalized copy.
  defp settle(result, _stored, _steps, :down), do: {:ok, result}

  defp settle(result, stored, steps, :up) do
    with {:ok, normalized} <- normalize(result, stored) do
      addresses = for {address, _opts} <- steps, uniq: true, do: address
      Util.reduce_ok(addresses, result, &settle_at(&2, &1, normalized))
    end
  end

  defp settle_at(document, address, normalized) do
    case {Transition.fetch(document, address), Transition.fetch(normalized, address)} do
      {{:ok, value}, {:ok, settled}} when value != settled ->
        document
        |> Transition.apply_steps([{address, from: value, to: settled}], :up)
        |> transitioned()

      _same_or_absent ->
        {:ok, document}
    end
  end

  defp single_source(result, source) do
    case Apply.unvalidated_sources(result, source) do
      [] ->
        :ok

      others ->
        refuse(
          :unvalidated_sources,
          "#{length(others) + 1} sources hold tables or functions; only #{source} can be validated"
        )
    end
  end

  # Step 7, on a separately normalized copy; the result itself is written.
  defp validate(repo, result, stored, source) do
    with {:ok, copy} <- normalize(result, stored) do
      opts = [data_repo: repo, transaction: :current, source_name: source]

      case Apply.validate_document(copy, opts) do
        {:ok, %Snapshot{} = snapshot} -> gate(snapshot)
        {:error, :source_not_found, message} -> refuse(:source_not_found, message)
        {:error, _kind, message} -> refuse(:validation, "could not validate: " <> message)
      end
    end
  end

  # Refuses on any deny, as stage 1 does without `:allow_denied`; logs each
  # diagnostic and the counts line when there are only warnings.
  defp gate(%Snapshot{diagnostics: diagnostics} = snapshot) do
    case {DiagnosticFormat.denied(diagnostics), diagnostics} do
      {:ok, []} ->
        :ok

      {:ok, _warnings} ->
        DiagnosticFormat.report(snapshot, &Logger.warning(&1))

      {{:denied, line}, _diagnostics} ->
        lines = Enum.map_join(diagnostics, "\n", &DiagnosticFormat.line/1)
        refuse(:denied, "#{line}\n#{lines}")
    end
  end

  defp write(repo, result, baseline) do
    case Catalog.write(repo, result, baseline, lock_timeout: :inherit) do
      {:ok, _outcome, _version} -> :ok
      {:error, %Catalog.Error{} = error} -> refuse(:catalog, Exception.message(error))
    end
  end

  defp normalize(document, stored) do
    case Normalize.document(document, stored) do
      {:ok, normalized} -> {:ok, normalized}
      {:error, %Normalize.Error{} = error} -> refuse(:invalid_value, Exception.message(error))
    end
  end

  defp transitioned({:ok, document}), do: {:ok, document}

  defp transitioned({:error, %Transition.Error{kind: kind} = error}),
    do: refuse(kind, Exception.message(error))

  defp refuse(kind, message),
    do: {:error, %Error{kind: kind, message: "metadata migration refused: #{message}"}}
end
