defmodule Authzura.Sources.Native do
  @moduledoc """
  Reads permissions installed with `Authzura.Native.Schema`. The source repo
  holds the policy, while the instance repo supplies the tracked tables.
  """
  @behaviour Authzura.Source

  alias Authzura.Adapters.Postgres
  alias Authzura.Model.Snapshot
  alias Authzura.Native.{Policy, Schema}
  alias Authzura.Source
  alias Authzura.Sources.Native.{Derive, Filter, Loader}
  alias Authzura.Store
  alias EctoEvolver.Adapters.Postgres, as: Identifier

  @impl true
  def load(opts), do: safe(fn -> opts |> config() |> load_snapshot() end)

  defp load_snapshot(cfg) do
    with {:ok, loaded} <-
           Source.consistent(cfg, fn -> policy(cfg) end, &data(cfg, &1), fn -> current(cfg) end) do
      snapshot(cfg, loaded)
    end
  end

  @doc "Reads uncommitted policy in the current migration transaction."
  @spec load_current_transaction(keyword()) :: {:ok, Snapshot.t()} | {:error, term()}
  def load_current_transaction(opts) do
    cfg = config(opts)

    unless cfg.repo == cfg.data_repo and cfg.repo.in_transaction?(),
      do: raise(ArgumentError, "native migration requires one repo in a transaction")

    safe(fn ->
      with {:ok, metadata} <- policy(cfg),
           {:ok, {_, loaded}} <- data(cfg, metadata) do
        snapshot(cfg, Map.put(loaded, :metadata, metadata))
      end
    end)
  end

  @impl true
  def version(opts, _cache) do
    with {:ok, version} <- safe(fn -> current(config(opts)) end), do: {:ok, version, nil}
  end

  @impl true
  def parse_input(json, ctx), do: Filter.parse(json, :input, ctx)

  @impl true
  def load_role(opts, role_id, %Snapshot{} = snapshot) do
    cfg = config(opts)

    ctx = %{
      adapter: cfg.adapter,
      session_variables: Keyword.get(opts, :tenant_session_variables, [])
    }

    before_query(opts, :before_load_role)

    with {:ok, raw} <- safe(fn -> read_role(cfg, role_id) end) do
      {:ok, Derive.effective(raw, snapshot, ctx)}
    end
  end

  defp read_role(cfg, id), do: Source.read_only(cfg.repo, fn -> role(cfg, id) end)

  defp role(cfg, role_id) do
    case Policy.tenant_role_rows(cfg, [role_id]) do
      [[id, tenant, base, counter, digest]] ->
        {:ok,
         %{
           id: id,
           tenant_id: tenant,
           base_role_id: base,
           version: {counter, digest},
           permissions: Loader.permissions(cfg, id)
         }}

      [] ->
        {:error, :not_found}
    end
  end

  @impl true
  def role_versions(opts, role_ids) do
    before_query(opts, :before_role_versions)

    safe(fn ->
      rows = Policy.tenant_role_rows(config(opts), role_ids)
      {:ok, Map.new(rows, fn [id, _, _, counter, digest] -> {id, {counter, digest}} end)}
    end)
  end

  if Application.compile_env(:authzura, :test_hooks, false) do
    defp before_verify(opts), do: opts[:before_verify]

    defp before_query(opts, key) do
      if hook = opts[key], do: hook.()
    end
  else
    defp before_verify(_opts), do: nil
    defp before_query(_opts, _key), do: :ok
  end

  @doc false
  @spec instance(atom()) :: {:ok, map()} | {:error, :not_native | :not_ready}
  def instance(instance) do
    case Store.source_config(instance) do
      {:ok, %{source: __MODULE__, opts: opts, assignments: mode}} ->
        {:ok,
         Map.merge(config(opts), %{
           assignments: mode,
           tenant_session_variables: opts[:tenant_session_variables]
         })}

      {:ok, _} ->
        {:error, :not_native}

      error ->
        error
    end
  end

  @doc false
  def config(opts) do
    repo = Keyword.fetch!(opts, :repo)
    prefix = Schema.prefix!(opts)

    retries = Keyword.get(opts, :max_retries, 3)
    unless is_integer(retries) and retries >= 0, do: raise(ArgumentError, "invalid max_retries")

    %{
      repo: repo,
      data_repo: Keyword.get(opts, :data_repo, repo),
      adapter: Keyword.get(opts, :adapter, Postgres),
      prefix: Identifier.escape_identifier(prefix),
      max_retries: retries,
      before_verify: before_verify(opts)
    }
  end

  # Native queries name only Authzura's own tables, so a missing table means a
  # database without the schema, or another `:prefix`.
  @doc false
  @spec safe((-> result)) :: result | {:error, module() | :native_schema_not_installed}
        when result: term()
  def safe(fun) do
    fun.()
  rescue
    error in Postgrex.Error -> {:error, query_error(error)}
    error in DBConnection.ConnectionError -> {:error, error.__struct__}
  end

  defp query_error(%{postgres: %{code: :undefined_table}}), do: :native_schema_not_installed
  defp query_error(error), do: error.__struct__

  defp policy(cfg) do
    with {:ok, raw} <- Loader.read(cfg), do: {:ok, {raw, Policy.system_version(cfg)}}
  end

  defp data(%{adapter: adapter, data_repo: repo}, {%{refs: refs}, _} = metadata) do
    with {:ok, tables, _fks} <- adapter.introspect(repo, refs),
         {:ok, fingerprint} <- adapter.fingerprint(repo, refs) do
      {:ok, {metadata, %{tables: tables, fingerprint: fingerprint}}}
    end
  end

  defp snapshot(cfg, %{metadata: {raw, version}, tables: tables, fingerprint: fingerprint}),
    do: {:ok, Loader.snapshot(cfg, raw, tables, {version, fingerprint})}

  defp current(%{repo: repo, data_repo: data_repo, adapter: adapter} = cfg) do
    with {:ok, {version, refs}} <-
           Source.read_only(repo, fn -> {:ok, {Policy.system_version(cfg), Loader.refs(cfg)}} end),
         {:ok, fingerprint} <- adapter.fingerprint(data_repo, refs),
         do: {:ok, {version, fingerprint}}
  end
end
