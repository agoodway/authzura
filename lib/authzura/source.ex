defmodule Authzura.Source do
  @moduledoc """
  Behaviour for a permission source: where permissions come from.

  A source loads an immutable `Authzura.Model.Snapshot`, reports a cheap
  version so a caller can tell when the snapshot is stale (with a cache of
  its own choosing, kept between polls by the caller), and parses
  untrusted caller input into the source-independent filter AST.
  The native source also loads individual tenant roles on demand.

  A source only translates. The Store runs `Authzura.Validator` on every
  snapshot `c:load/1` returns before publishing it, so a source need not
  (and should not) validate: filters are type-checked there and a
  relationship becomes `preloadable?` only when the Validator grants it.
  """

  alias Authzura.AST
  alias Authzura.Model.{RoleOverlay, Snapshot}

  @doc "Loads a snapshot. The snapshot's `version` equals what `c:version/2` reports for it."
  @callback load(opts :: keyword()) :: {:ok, Snapshot.t()} | {:error, term()}

  @doc """
  Reads the current version without loading a snapshot. `cache` is `nil` on
  the first call and afterwards what the previous successful call returned;
  a source may keep anything there that lets the next poll skip work, as
  long as the version is the one a fresh read would report.
  """
  @callback version(opts :: keyword(), cache :: term()) ::
              {:ok, version :: term(), cache :: term()} | {:error, term()}

  @doc "Parses an input filter against `ctx.table`. Errors carry the path and the reason."
  @callback parse_input(json :: map(), ctx :: map()) ::
              {:ok, AST.t()} | {:error, [{[String.t()], term()}]}

  @doc "Derives a tenant role against the published system snapshot, or returns `:not_found`."
  @callback load_role(opts :: keyword(), role_id :: String.t(), Snapshot.t()) ::
              {:ok, RoleOverlay.t()} | {:error, term()}

  @doc "Reads counters and digests for the given tenant roles, omitting missing roles."
  @callback role_versions(opts :: keyword(), [String.t()]) ::
              {:ok, %{String.t() => {integer(), binary()}}} | {:error, term()}

  @optional_callbacks load_role: 3, role_versions: 2

  @doc "Keeps policy and assignment data out of query logs and telemetry."
  @spec quiet(keyword()) :: keyword()
  def quiet(opts), do: [log: false, telemetry_event: nil] ++ opts

  @doc false
  # A stronger isolation level can retain a snapshot taken before a lock.
  @spec read_committed?(module()) :: boolean()
  def read_committed?(repo),
    do: repo.query!("SHOW transaction_isolation", [], quiet([])).rows == [["read committed"]]

  @isolation "SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY"

  @doc false
  def consistent(cfg, policy, data, current),
    do: attempt(cfg, {policy, data, current}, 0)

  defp attempt(%{max_retries: max}, _, retry) when retry > max, do: {:error, :unstable_source}

  defp attempt(cfg, {policy, data, current} = reads, retry) do
    with {:ok, {metadata, loaded}} <- read(cfg, policy, data),
         :ok <- verify(cfg, metadata, loaded, current, retry) do
      {:ok, Map.put(loaded, :metadata, metadata)}
    else
      :changed -> attempt(cfg, reads, retry + 1)
      {:error, _reason} = error -> error
    end
  end

  defp read(%{repo: repo, data_repo: repo}, policy, data) do
    read_only(repo, fn ->
      with {:ok, metadata} <- policy.(), do: data.(metadata)
    end)
  end

  defp read(%{repo: repo, data_repo: other}, policy, data) do
    with {:ok, metadata} <- read_only(repo, policy) do
      read_only(other, fn -> data.(metadata) end)
    end
  end

  # Separate snapshots need a version comparison after introspection.
  defp verify(%{repo: repo, data_repo: repo}, _, _, _, _), do: :ok

  defp verify(%{before_verify: hook}, {_, version}, %{fingerprint: fingerprint}, current, retry) do
    if hook, do: hook.(retry)

    case current.() do
      {:ok, {^version, ^fingerprint}} -> :ok
      {:ok, _other} -> :changed
      {:error, _reason} = error -> error
    end
  end

  @doc false
  def read_only(repo, fun) do
    repo.transaction(fn ->
      with {:ok, _result} <- repo.query(@isolation),
           {:ok, value} <- fun.() do
        value
      else
        {:error, reason} -> repo.rollback(reason)
      end
    end)
  end

  @doc false
  # Runs `fun` in a transaction of its own (`:own`, as `read_only/2`) or on
  # the caller's connection and transaction (`:current`), which must be open.
  @spec in_transaction(:own | :current, module(), (-> result)) :: result | {:error, term()}
        when result: {:ok, term()} | {:error, term()}
  def in_transaction(:own, repo, fun), do: read_only(repo, fun)

  def in_transaction(:current, repo, fun) do
    unless repo.in_transaction?() do
      raise ArgumentError, "transaction: :current needs #{inspect(repo)} to be in a transaction"
    end

    fun.()
  end

  def in_transaction(other, _repo, _fun),
    do: raise(ArgumentError, "transaction must be :own or :current, got: #{inspect(other)}")
end
