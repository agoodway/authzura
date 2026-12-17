defmodule Authzura.Native.Audit do
  @moduledoc """
  Appends audit events in the same transaction as the policy change.
  Use a deploy repo for retention. The writer only needs INSERT on audit events.
  """

  alias Authzura.Native.Policy
  alias Authzura.Source
  alias Authzura.Sources.Native
  alias DBConnection.{ConnectionError, EncodeError}
  alias Ecto.Multi
  alias Jason.EncodeError, as: JsonEncodeError
  alias Postgrex.Error, as: PostgresError
  alias Protocol.UndefinedError

  # Multi includes earlier results in a rollback. Keep the pending payload
  # out of inspected changes, including host error reports.
  @derive {Inspect, only: []}
  @enforce_keys [:events]
  defstruct @enforce_keys
  @opaque t :: %__MODULE__{events: [map()]}

  @typep change :: (-> {:ok, map(), map() | [map()]} | {:error, term()})

  @doc """
  Adds an audit insert to a host transaction.

  Pass a string `:kind` and the target `:instance` (default `Authzura`).
  Optional fields include `:tenant_id`, `:actor`, `:role_id`, `:role_name`,
  `:subject_type`, `:subject_id`, `:before`, `:after` and `:reason`.
  Run the multi through the native source's repo.
  """
  @spec record(Multi.t(), map()) :: Multi.t()
  def record(%Multi{} = multi, %{kind: _} = event) do
    instance = Map.get(event, :instance, Authzura)

    Multi.run(multi, {:authzura_audit, number()}, fn repo, _changes ->
      with {:ok, cfg} <- Native.instance(instance),
           :ok <- same_repo(repo, cfg) do
        insert(cfg, [event])
      end
    end)
  end

  @doc "Deletes events strictly older than `:before` through the supplied deploy `:repo`."
  @spec prune(atom(), keyword()) ::
          {:ok, non_neg_integer()} | {:error, :not_native | :not_ready | :audit_failed}
  def prune(instance, opts) do
    with {:ok, cfg} <- Native.instance(instance) do
      deploy = %{cfg | repo: Keyword.fetch!(opts, :repo)}
      %DateTime{} = before = Keyword.fetch!(opts, :before)
      sql = "DELETE FROM #{cfg.prefix}.audit_events WHERE occurred_at < $1"
      {:ok, Policy.query!(deploy, sql, [before]).num_rows}
    end
  rescue
    _ in [PostgresError, ConnectionError, EncodeError] -> {:error, :audit_failed}
  end

  @doc false
  @spec write(map(), keyword(), :authzura_assignment | :authzura_role, change()) ::
          Multi.t() | {:ok, map()} | {:error, term()}
  def write(cfg, opts, kind, fun) do
    n = number()
    step = {kind, n}

    multi =
      opts
      |> Keyword.get(:multi, Multi.new())
      |> Multi.run(step, fn repo, _ -> change(repo, cfg, fun) end)
      |> Multi.run({:authzura_audit, n}, fn _, changes ->
        %__MODULE__{events: events} = Map.fetch!(changes, step).audit_events
        insert(cfg, events, opts)
      end)

    if Keyword.has_key?(opts, :multi), do: multi, else: execute(cfg.repo, multi, step)
  end

  defp number, do: System.unique_integer([:positive, :monotonic])

  defp same_repo(repo, %{repo: repo}), do: :ok
  defp same_repo(_, _), do: {:error, :repo_mismatch}

  defp change(repo, cfg, fun) do
    with :ok <- same_repo(repo, cfg),
         {:ok, result, events} <- fun.() do
      {:ok, Map.put(result, :audit_events, %__MODULE__{events: List.wrap(events)})}
    end
  end

  defp execute(repo, multi, step) do
    case repo.transaction(multi, Source.quiet([])) do
      {:ok, changes} -> {:ok, changes |> Map.fetch!(step) |> Map.delete(:audit_events)}
      {:error, _, reason, _} -> {:error, reason}
    end
  end

  defp insert(cfg, events, opts \\ []) do
    context = opts |> Keyword.take([:actor, :reason]) |> Map.new()
    Enum.each(events, &append(cfg, Map.merge(&1, context)))
    {:ok, length(events)}
  rescue
    _ in [
      PostgresError,
      ConnectionError,
      EncodeError,
      JsonEncodeError,
      UndefinedError
    ] ->
      {:error, :audit_failed}
  end

  # Preserve the exact numeric values of PostgreSQL snapshots.
  defp json(nil), do: nil
  defp json({:json, value}) when is_binary(value), do: value
  defp json(value), do: Jason.encode!(value)

  defp append(%{prefix: prefix} = cfg, event) do
    Policy.query!(
      cfg,
      """
      INSERT INTO #{prefix}.audit_events
        (tenant_id, actor, kind, role_id, role_name, subject_type, subject_id, before, after, reason)
      VALUES ($1, $2, $3, $4::text::uuid, $5, $6, $7, $8::text::jsonb, $9::text::jsonb, $10)
      """,
      [
        event[:tenant_id],
        event[:actor],
        to_string(event.kind),
        event[:role_id],
        event[:role_name],
        event[:subject_type],
        event[:subject_id],
        json(event[:before]),
        json(event[:after]),
        event[:reason]
      ]
    )
  end
end
