defmodule Authzura.Store.RoleCache do
  @moduledoc """
  Tenant roles for one Store. Hits read the immutable overlay directly
  from ETS. The Store serializes misses and publication, while supervised
  tasks perform the bounded, single-flight database reads and validation.
  """

  alias Authzura.Model.{Diagnostic, RoleOverlay}
  alias Authzura.Native.Policy
  alias Authzura.{Session, Store, Telemetry}
  alias Authzura.Sources.Native
  alias Authzura.Sources.Native.Derive
  alias Authzura.Store.{Freshness, Generation}
  alias Task.Supervisor, as: TaskSupervisor

  @forbidden {:error, :forbidden}
  @unavailable {:error, :not_ready}

  @doc false
  @spec new(map()) :: map()
  def new(_config) do
    {:ok, supervisor} = TaskSupervisor.start_link()
    table = :ets.new(__MODULE__, [:public, :set, read_concurrency: true])
    %{table: table, supervisor: supervisor, pending: %{}, queue: :queue.new(), running: %{}}
  end

  @doc "Resolves and pins the session and permissions for one operation."
  @spec view(atom(), Generation.t(), Session.t()) ::
          {:ok, Generation.t(), Session.t()} | {:error, :forbidden | Store.unavailable()}
  def view(
        instance,
        %Generation{config: %{source: {Native, _}}} = generation,
        %Session{} = session
      ) do
    deadline = System.monotonic_time(:millisecond) + generation.config.role_load_timeout
    resolve(instance, generation, session, deadline, 1)
  rescue
    # A Store restart can delete its ETS table between lookup and use.
    ArgumentError -> @unavailable
  catch
    :exit, _ -> @unavailable
  end

  def view(_instance, %Generation{} = generation, %Session{} = session),
    do: {:ok, generation, session}

  defp resolve(instance, generation, session, deadline, retries) do
    with :ok <- stamp(generation.config.assignments, instance, session),
         :retry <- resolve_role(generation, session, deadline) do
      retry(instance, session, deadline, retries)
    end
  end

  defp retry(_, _, _, 0), do: @unavailable

  defp retry(instance, session, deadline, retries) do
    with {:ok, generation} <- Store.current(instance) do
      resolve(instance, generation, session, deadline, retries - 1)
    end
  end

  defp stamp(:claims, _, _), do: :ok
  defp stamp(:table, instance, %Session{stamp: {instance, :system}}), do: :ok

  defp stamp(:table, instance, %Session{stamp: {instance, tenant}, tenant: tenant})
       when is_binary(tenant), do: :ok

  defp stamp(_, _, _), do: @forbidden

  # A trusted backend session was already resolved by system_session/2.
  defp resolve_role(
         %Generation{instance: instance} = generation,
         %Session{stamp: {instance, :system}, tenant: nil} = session,
         deadline
       ),
       do: by_id(generation, session, deadline)

  # System names never contain a hyphen. Keep tenant UUIDs off the name scan.
  defp resolve_role(
         %Generation{config: %{assignments: :claims}, snapshot: snapshot} = generation,
         %Session{role: <<_::binary-size(8), "-", _::binary>> = id} = session,
         deadline
       ) do
    if Map.has_key?(snapshot.roles, id),
      do: @forbidden,
      else: tenant(generation, session, deadline)
  end

  defp resolve_role(
         %Generation{config: %{assignments: :claims}, snapshot: snapshot} = generation,
         %Session{role: name} = session,
         _
       )
       when is_binary(name) do
    case Generation.system_role_id(snapshot, name) do
      nil -> @forbidden
      id -> {:ok, generation, Session.with_role(session, id, name)}
    end
  end

  defp resolve_role(%Generation{config: %{assignments: :claims}}, _, _), do: @forbidden

  defp resolve_role(generation, session, deadline), do: by_id(generation, session, deadline)

  defp by_id(
         %Generation{snapshot: snapshot} = generation,
         %Session{role: id} = session,
         deadline
       ) do
    case snapshot.roles[id] do
      %{name: name, system?: true} -> {:ok, generation, Session.with_role(session, id, name)}
      _ -> tenant(generation, session, deadline)
    end
  end

  defp tenant(_, %Session{stamp: {_, :system}}, _), do: @forbidden

  defp tenant(generation, %Session{tenant: tenant, role: id} = session, deadline)
       when is_binary(tenant) do
    with true <- Policy.role_id?(id),
         {:entry, %RoleOverlay{tenant: ^tenant, role_id: ^id, base_name: name} = role, stamp} <-
           fetch(generation, id, deadline),
         :ok <- fresh(generation.config, stamp),
         {:ok, view} <- Generation.overlay(generation, role) do
      {:ok, view, Session.with_role(session, id, name)}
    else
      {:error, _} = error -> error
      :retry -> :retry
      _ -> @forbidden
    end
  end

  defp tenant(_, _, _), do: @forbidden

  @doc "Returns the current cached role's diagnostics without loading the role."
  @spec diagnostics(atom(), String.t()) :: {:ok, [Diagnostic.t()]} | {:error, :not_ready}
  def diagnostics(instance, id) do
    with {:ok, %Generation{role_cache: table, seq: seq}} when not is_nil(table) <-
           Store.current(instance),
         [{^id, ^seq, %RoleOverlay{diagnostics: issues}, _, _}] <- :ets.lookup(table, id) do
      {:ok, issues}
    else
      _ -> @unavailable
    end
  rescue
    ArgumentError -> @unavailable
  end

  defp fetch(
         %Generation{role_cache: table, seq: seq, config: config, owner: owner} = generation,
         id,
         deadline
       ) do
    case lookup(table, seq, id, config) do
      :miss ->
        with {:ok, timeout} <- remaining(deadline) do
          result = GenServer.call(owner, {:role, id, seq, deadline}, timeout)
          confirm(generation, result)
        end

      result ->
        result
    end
  end

  defp remaining(deadline) do
    case deadline - System.monotonic_time(:millisecond) do
      ms when ms > 0 -> {:ok, ms}
      _ -> @unavailable
    end
  end

  # The system generation may have changed or gone stale while we waited.
  defp confirm(%Generation{instance: name, seq: seq, incarnation: incarnation}, result) do
    case Store.current(name) do
      {:ok, %Generation{incarnation: ^incarnation, seq: ^seq}} -> result
      {:ok, %Generation{incarnation: ^incarnation}} -> :retry
      {:ok, _} -> @unavailable
      error -> error
    end
  end

  defp lookup(table, seq, id, config) do
    case :ets.lookup(table, id) do
      [{^id, ^seq, {:failure, retry}, _, _}] ->
        if Freshness.waiting?(retry, seq, Freshness.now(config.clock)),
          do: @unavailable,
          else: :miss

      [{^id, ^seq, value, stamp, _}] ->
        :ets.update_element(table, id, {5, touch(config)})
        entry(value, stamp)

      _ ->
        :miss
    end
  end

  defp entry(:absent, _), do: @forbidden
  defp entry(%RoleOverlay{} = role, stamp), do: {:entry, role, stamp}

  defp fresh(config, stamp) do
    if Freshness.fresh?(config, stamp), do: :ok, else: {:error, :stale_permissions}
  end

  defp touch(config), do: {Freshness.now(config.clock), System.unique_integer([:monotonic])}

  @doc false
  @spec request(map(), String.t(), integer(), integer(), GenServer.from()) :: map()
  def request(%{active: %{seq: seq}, role_cache: cache} = state, id, seq, deadline, from) do
    case lookup(cache.table, seq, id, state.config) do
      :miss -> enqueue(state, id, deadline, from)
      result -> reply(state, from, result)
    end
  end

  def request(state, _, _, _, from), do: reply(state, from, :retry)

  defp reply(state, from, result) do
    GenServer.reply(from, result)
    state
  end

  defp enqueue(%{role_cache: cache} = state, id, deadline, from) do
    case cache.pending do
      %{^id => {prior, waiters}} ->
        put_in(state.role_cache.pending[id], {max(prior, deadline), [from | waiters]})

      _ ->
        state
        |> put_in([:role_cache, :pending, id], {deadline, [from]})
        |> put_in([:role_cache, :queue], :queue.in(id, cache.queue))
        |> dispatch()
    end
  end

  defp dispatch(%{role_cache: %{running: running}, config: %{max_role_loads: limit}} = state)
       when map_size(running) >= limit, do: state

  defp dispatch(%{role_cache: cache} = state) do
    case :queue.out(cache.queue) do
      {:empty, _} ->
        state

      {{:value, id}, rest} ->
        {deadline, _} = cache.pending[id]
        state |> put_in([:role_cache, :queue], rest) |> launch(id, deadline)
    end
  end

  defp launch(%{role_cache: cache, active: %{seq: seq}, instance: instance} = state, id, deadline) do
    case remaining(deadline) do
      {:ok, timeout} ->
        started = Freshness.now(state.config.clock)
        task = TaskSupervisor.async_nolink(cache.supervisor, fn -> load(instance, seq, id) end)
        timer = Process.send_after(self(), {:role_timeout, task.ref}, timeout)
        job = %{id: id, started: started, deadline: deadline, task: task, timer: timer}
        put_in(state.role_cache.running[task.ref], job)

      @unavailable ->
        {{_, waiters}, pending} = Map.pop(cache.pending, id)
        Enum.each(waiters, &GenServer.reply(&1, @unavailable))
        state |> put_in([:role_cache, :pending], pending) |> dispatch()
    end
  end

  defp load(instance, seq, id) do
    with {:ok, %Generation{seq: ^seq} = generation} <- Store.current(instance),
         {:ok, %{source: source, opts: opts}} <- Store.source_config(instance),
         {:ok, value} <- read(source, opts, id, generation),
         {:ok, versions} <- source.role_versions(opts, [id]) do
      verify(value, versions[id])
    else
      _ -> :failed
    end
  rescue
    _ -> :failed
  catch
    _, _ -> :failed
  end

  defp read(source, opts, id, %Generation{snapshot: snapshot, config: config, seq: seq}) do
    case source.load_role(opts, id, snapshot) do
      {:ok, %RoleOverlay{role_id: ^id} = role} ->
        checked = Derive.validate(role, snapshot, config.adapter)
        {:ok, %{checked | system_seq: seq}}

      {:error, :not_found} ->
        {:ok, :absent}

      _ ->
        :failed
    end
  end

  defp verify(:absent, nil), do: :absent
  defp verify(%RoleOverlay{version: version} = role, version), do: role
  defp verify(_, _), do: :retry

  @doc false
  @spec handle_info(map(), term()) :: map()
  def handle_info(state, {:role_timeout, ref}), do: finish(state, ref, :timeout)
  def handle_info(state, {:DOWN, ref, :process, _, _}), do: finish(state, ref, :failed)
  def handle_info(state, {ref, result}) when is_reference(ref), do: finish(state, ref, result)
  def handle_info(state, _), do: state

  defp finish(%{role_cache: cache} = state, ref, result) do
    case Map.pop(cache.running, ref) do
      {nil, _} ->
        state

      {%{id: id} = job, running} ->
        stop(job, result)
        {{_, waiters}, pending} = Map.pop(cache.pending, id)
        reply = publish(state, job, reconcile(job, result))
        Enum.each(waiters, &GenServer.reply(&1, reply))
        dispatch(%{state | role_cache: %{cache | pending: pending, running: running}})
    end
  end

  # A poll can run after the task verified its version but before the
  # Store handles the result. Respect its observation before publishing.
  defp reconcile(_, result) when result in [:timeout, :failed], do: result

  defp reconcile(%{deadline: deadline} = job, result) do
    case {remaining(deadline), Map.fetch(job, :observed)} do
      {@unavailable, _} -> :timeout
      {_, {:ok, version}} -> verify(result, version)
      _ -> result
    end
  end

  defp stop(%{task: task, timer: timer}, result) do
    Process.cancel_timer(timer)
    Process.demonitor(task.ref, [:flush])
    if result == :timeout, do: Process.exit(task.pid, :kill)
  end

  defp publish(state, _, :retry) do
    event(state, :load, :discarded)
    :retry
  end

  defp publish(%{active: %{seq: seq}, role_cache: cache} = state, job, status)
       when status in [:failed, :timeout] do
    prior =
      case :ets.lookup(cache.table, job.id) do
        [{_, _, {:failure, retry}, _, _}] -> retry
        _ -> nil
      end

    retry = Freshness.retry(state.backoff, prior, seq, Freshness.now(state.config.clock))
    insert(state, job, {:failure, retry})
    event(state, :load, status)
    @unavailable
  end

  defp publish(state, job, value) do
    insert(state, job, value)
    event(state, :load, if(value == :absent, do: :absent, else: :ok))
    entry(value, job.started)
  end

  defp insert(
         %{role_cache: %{table: table}, active: %{seq: seq}, config: config} = state,
         job,
         value
       ) do
    if :ets.info(table, :size) >= config.max_tenant_roles and not :ets.member(table, job.id) do
      [oldest, _] =
        table
        |> :ets.match({:"$1", :_, :_, :_, :"$2"})
        |> Enum.min_by(&List.last/1)

      evict(state, oldest, :capacity)
    end

    :ets.insert(table, {job.id, seq, value, job.started, touch(config)})
  end

  defp event(state, event, result), do: Telemetry.role_cache(state.instance, event, result)

  defp evict(state, id, reason) do
    :ets.delete(state.role_cache.table, id)
    event(state, :evict, reason)
  end

  @doc false
  @spec clear(map()) :: map()
  def clear(%{role_cache: cache} = state) do
    :ets.delete_all_objects(cache.table)
    for {_, job} <- cache.running, do: stop(job, :timeout)
    for {_, {_, waiters}} <- cache.pending, from <- waiters, do: GenServer.reply(from, :retry)
    %{state | role_cache: %{cache | pending: %{}, running: %{}, queue: :queue.new()}}
  end

  # Project metadata inside ETS. Polling must not copy every cached
  # permission and predicate into the Store's heap.
  @metadata [
    {{:"$1", :_, %{version: :"$2"}, :_, {:"$3", :_}}, [], [{{:"$1", :"$2", :"$3"}}]},
    {{:"$1", :_, :absent, :_, :_}, [], [{{:"$1", :absent, 0}}]},
    {{:"$1", :_, {:failure, :_}, :_, {:"$2", :_}}, [], [{{:"$1", :failure, :"$2"}}]}
  ]

  @doc false
  @spec poll(map(), integer()) :: map()
  def poll(%{role_cache: cache} = state, checked_at) do
    entries =
      cache.table
      |> :ets.select(@metadata)
      |> Enum.reduce(%{}, &collect(&1, &2, state, checked_at))

    ids = Map.keys(entries) ++ Enum.map(cache.running, fn {_, job} -> job.id end)
    renew(state, entries, ids, checked_at)
  end

  defp collect({id, version, used}, entries, state, now) do
    interval = state.config.poll_interval

    cond do
      version == :absent ->
        evict(state, id, :absent)
        entries

      is_integer(interval) and now - used >= 10 * interval ->
        evict(state, id, :idle)
        entries

      version == :failure ->
        entries

      true ->
        Map.put(entries, id, version)
    end
  end

  defp renew(state, _, [], _), do: state

  defp renew(state, entries, ids, checked_at) do
    with {:ok, %{source: source, opts: opts}} <- Store.source_config(state.instance),
         {:ok, versions} <- source.role_versions(opts, ids) do
      Enum.each(entries, &refresh(&1, state, versions, checked_at))

      update_in(state.role_cache.running, &observe(&1, versions))
    else
      _ -> state
    end
  rescue
    _ -> state
  catch
    _, _ -> state
  end

  defp observe(jobs, versions),
    do: Map.new(jobs, fn {ref, job} -> {ref, Map.put(job, :observed, versions[job.id])} end)

  defp refresh({id, version}, state, versions, checked_at) do
    if versions[id] == version do
      :ets.update_element(state.role_cache.table, id, {4, checked_at})
    else
      evict(state, id, :changed)
    end
  end
end
