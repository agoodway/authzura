defmodule Authzura.Store.RoleCacheTest do
  use Authzura.CommittedCase

  alias Authzura.{NativeFixture, Store, TelemetryHelper}
  alias Authzura.Parity.Fixture
  alias Authzura.Sources.Native
  alias Ecto.UUID

  @grant %{table: {"public", "articles"}, operation: :select, columns: ["id", "title"]}
  @load [:authzura, :role_cache, :load]
  @evict [:authzura, :role_cache, :evict]
  @execute [:authzura, :execute, :start]
  @events [
    @load,
    @evict,
    @execute,
    [:authzura, :execute, :stop],
    [:authzura, :input, :start],
    [:authzura, :input, :stop]
  ]

  setup %{test: instance} do
    base = NativeFixture.system_role(Repo, "reader", [@grant])
    role = tenant(base, "subset")
    TelemetryHelper.forward!(make_ref(), @events, instance: instance)
    %{base: base, role: role, clock: :atomics.new(1, signed: true)}
  end

  defp tenant(base, name),
    do: NativeFixture.tenant_role(Repo, "org", name, base, [@grant])

  defp start(ctx, opts \\ []) do
    {hooks, opts} = Keyword.split(opts, [:before_load_role, :before_role_versions])
    clock = ctx.clock

    defaults = [
      name: ctx.test,
      repo: Repo,
      source: {Native, hooks},
      poll_interval: nil,
      clock: fn :millisecond -> :atomics.get(clock, 1) end
    ]

    pid =
      start_supervised!({Authzura, Keyword.merge(defaults, opts)},
        restart: :temporary,
        id: make_ref()
      )

    :ok = Authzura.reload(ctx.test)
    pid
  end

  defp session(ctx, id, tenant \\ "org"),
    do: NativeFixture.stamped_session(ctx.test, tenant, id, "reader", %{})

  defp columns(ctx), do: columns(ctx, ctx.role)

  defp columns(ctx, id),
    do: Authzura.allowed_columns(session(ctx, id), "articles", instance: ctx.test)

  defp sql(statement, params \\ []),
    do: Repo.query!(statement, params, log: false, telemetry_event: nil)

  defp narrow(id),
    do: sql("UPDATE authzura.permissions SET columns = '{id}' WHERE role_id=$1::text::uuid", [id])

  defp gate do
    owner = self()

    fn ->
      send(owner, {:gated, self()})

      receive do
        :release -> :ok
      end
    end
  end

  defp gated do
    assert_receive {:gated, pid}, 2_000
    pid
  end

  defp once(hook) do
    count = :atomics.new(1, [])
    fn -> if :atomics.add_get(count, 1, 1) == 1, do: hook.() end
  end

  defp loads, do: for({@load, metadata} <- TelemetryHelper.drain(), do: metadata)

  test "cold load then hit", ctx do
    start(ctx)
    assert {:ok, ["id", "title"]} = columns(ctx)
    assert {:ok, ["id", "title"]} = columns(ctx)
    assert [metadata] = loads()
    assert Enum.sort(Map.keys(metadata)) == [:instance, :result]
  end

  test "single-flight", ctx do
    start(ctx, before_load_role: gate())
    reads = for _ <- 1..10, do: Task.async(fn -> columns(ctx) end)
    send(gated(), :release)
    assert Enum.all?(Task.await_many(reads), &(&1 == {:ok, ["id", "title"]}))
    assert [_] = loads()
  end

  test "bounded concurrent loads", ctx do
    roles = for i <- 1..5, do: tenant(ctx.base, "subset_#{i}")
    start(ctx, max_role_loads: 2, before_load_role: gate())
    reads = for id <- roles, do: Task.async(fn -> columns(ctx, id) end)

    for _ <- 1..2 do
      pair = [gated(), gated()]
      refute_receive {:gated, _}, 30
      Enum.each(pair, &send(&1, :release))
    end

    send(gated(), :release)
    assert Enum.all?(Task.await_many(reads), &(&1 == {:ok, ["id", "title"]}))
  end

  test "load timeout fails closed and backs off", ctx do
    start(ctx, role_load_timeout: 500, backoff: 100, before_load_role: once(gate()))
    assert {:error, :not_ready} = columns(ctx)
    assert {:error, :not_ready} = columns(ctx)
    :atomics.add(ctx.clock, 1, 101)
    assert {:ok, _} = columns(ctx)
  end

  test "tenant mismatch", ctx do
    start(ctx)

    for tenant <- ["another", :system] do
      assert {:error, :forbidden} =
               Authzura.allowed_columns(session(ctx, ctx.role, tenant), "articles",
                 instance: ctx.test
               )
    end

    assert {:ok, _} = columns(ctx)
  end

  test "system seq change rebuilds tenant role", ctx do
    start(ctx)
    assert {:ok, ["id", "title"]} = columns(ctx)

    Repo.transaction(fn ->
      sql("SET LOCAL authzura.system_write = 'on'")
      narrow(ctx.base)
    end)

    :ok = Authzura.reload(ctx.test)
    assert {:ok, ["id"]} = columns(ctx)
    assert [_, _] = loads()
  end

  test "role edit dropped on poll", ctx do
    start(ctx)
    assert {:ok, ["id", "title"]} = columns(ctx)
    narrow(ctx.role)
    Store.poll(ctx.test)
    assert {:ok, ["id"]} = columns(ctx)
  end

  test "tenant digest restore", ctx do
    start(ctx)
    assert {:ok, ["id", "title"]} = columns(ctx)
    narrow(ctx.role)

    sql("UPDATE authzura.policy_versions SET version=version-1 WHERE partition=$1", [
      "role:" <> ctx.role
    ])

    Store.poll(ctx.test)
    assert {:ok, ["id"]} = columns(ctx)
  end

  test "revocation during cold load", ctx do
    start(ctx, before_role_versions: once(gate()))
    read = Task.async(fn -> columns(ctx) end)
    worker = gated()
    sql("DELETE FROM authzura.permissions WHERE role_id=$1::text::uuid", [ctx.role])
    send(worker, :release)
    assert {:error, :forbidden} = Task.await(read)
    assert {:error, :forbidden} = columns(ctx)
  end

  test "lost poll recovery", ctx do
    calls = :atomics.new(1, [])
    hook = fn -> if :atomics.add_get(calls, 1, 1) in [2, 3], do: raise("unavailable") end
    start(ctx, max_staleness: 10, before_role_versions: hook)
    assert {:ok, _} = columns(ctx)
    :atomics.add(ctx.clock, 1, 6)
    Store.poll(ctx.test)
    assert {:ok, _} = columns(ctx)
    :atomics.add(ctx.clock, 1, 6)
    Store.poll(ctx.test)
    assert {:error, :stale_permissions} = columns(ctx)

    assert {:error, :forbidden} =
             Authzura.allowed_columns(session(ctx, ctx.role, "foreign"), "articles",
               instance: ctx.test
             )

    Store.poll(ctx.test)
    assert {:ok, _} = columns(ctx)
    assert [_] = loads()
  end

  test "restart during load", ctx do
    store = start(ctx, before_load_role: gate())
    read = Task.async(fn -> columns(ctx) end)
    gated()
    ref = Process.monitor(store)
    Process.exit(store, :kill)
    assert_receive {:DOWN, ^ref, :process, ^store, _}, 2_000
    assert {:error, :not_ready} = Task.await(read)
    narrow(ctx.role)
    start(ctx)
    assert {:ok, ["id"]} = columns(ctx)
  end

  test "eviction at cap", ctx do
    second = tenant(ctx.base, "second")
    third = tenant(ctx.base, "third")
    start(ctx, max_tenant_roles: 2)

    for id <- [ctx.role, second, ctx.role, third, ctx.role, second] do
      assert {:ok, _} = columns(ctx, id)
    end

    assert_receive {:telemetry, @evict, metadata}
    assert Enum.sort(Map.keys(metadata)) == [:instance, :result]
    assert [_, _, _, _] = loads()
  end

  test "per-entry staleness uses the start of a cold load", ctx do
    start(ctx, max_staleness: 10, before_load_role: gate())
    read = Task.async(fn -> columns(ctx) end)
    worker = gated()
    :atomics.add(ctx.clock, 1, 11)
    Store.poll(ctx.test)
    send(worker, :release)
    assert {:error, :stale_permissions} = Task.await(read)
  end

  test "cache swap mid-operation", ctx do
    Fixture.seed!(Repo)
    start(ctx)
    session = session(ctx, ctx.role)
    hook = gate()

    read =
      Task.async(fn ->
        Authzura.all("articles", session, instance: ctx.test, after_view: hook)
      end)

    worker = gated()
    narrow(ctx.role)
    :ok = Authzura.reload(ctx.test)
    send(worker, :release)
    assert {:ok, [%{"title" => _, "id" => _} | _]} = Task.await(read)
    assert {:ok, ["id"]} = columns(ctx)
  end

  test "role-name recreation", ctx do
    start(ctx)
    assert {:ok, _} = columns(ctx)
    sql("DELETE FROM authzura.roles WHERE id=$1::text::uuid", [ctx.role])
    replacement = tenant(ctx.base, "subset")
    Store.poll(ctx.test)
    assert {:error, :forbidden} = columns(ctx)
    assert {:ok, _} = columns(ctx, replacement)
  end

  test "absent roles cached until the next poll", ctx do
    start(ctx)
    id = UUID.generate()
    for _ <- 1..2, do: assert({:error, :forbidden} = columns(ctx, id))
    assert [_] = loads()
    Store.poll(ctx.test)
    assert {:error, :forbidden} = columns(ctx, id)
    assert [_] = loads()
  end

  test "per-role diagnostics", ctx do
    sql(
      ~s|UPDATE authzura.permissions SET filter='{"v":1,"where":{"internal_notes":{"eq":"probe"}}}' WHERE role_id=$1::text::uuid|,
      [ctx.role]
    )

    start(ctx)
    assert {:error, :forbidden} = columns(ctx)

    assert {:ok, [%{reason: {:unknown_field, "internal_notes"}}]} =
             Authzura.diagnostics(ctx.test, role: ctx.role)

    assert {:ok, []} = Authzura.diagnostics(ctx.test)
  end

  test "telemetry role metadata", ctx do
    start(ctx)

    for {session, role} <- [
          {session(ctx, ctx.base, :system), "reader"},
          {session(ctx, ctx.role), :tenant_role},
          {session(ctx, UUID.generate()), :tenant_role}
        ] do
      Authzura.all_input("articles", session, %{}, instance: ctx.test)
      assert_received {:telemetry, @execute, %{role: ^role}}

      for {_event, metadata} <- TelemetryHelper.drain() do
        assert Map.get(metadata, :role, role) == role
      end
    end
  end

  test "idle eviction follows the last hit, independent of poll confirmations", ctx do
    start(ctx, poll_interval: 10_000, max_staleness: 200_000)
    assert {:ok, _} = columns(ctx)
    :atomics.add(ctx.clock, 1, 90_000)
    assert {:ok, _} = columns(ctx)
    :atomics.add(ctx.clock, 1, 15_000)
    Store.poll(ctx.test)
    refute_received {:telemetry, @evict, _}
    :atomics.add(ctx.clock, 1, 90_000)
    Store.poll(ctx.test)
    assert_received {:telemetry, @evict, _}
    assert {:ok, _} = columns(ctx)
    assert [_, _] = loads()
  end

  test "two consecutive publication races exhaust the retry", ctx do
    start(ctx, before_role_versions: gate())
    read = Task.async(fn -> columns(ctx) end)

    for limit <- [2, 1] do
      worker = gated()

      sql("UPDATE authzura.permissions SET row_limit=$1 WHERE role_id=$2::text::uuid", [
        limit,
        ctx.role
      ])

      send(worker, :release)
    end

    assert {:error, :not_ready} = Task.await(read)
  end

  test "a poll reconciles a verified load waiting for publication", ctx do
    store = start(ctx, before_role_versions: once(gate()))
    read = Task.async(fn -> columns(ctx) end)
    worker = gated()
    monitor = Process.monitor(worker)
    :sys.suspend(store)

    try do
      send(store, :poll)
      send(worker, :release)
      assert_receive {:DOWN, ^monitor, :process, ^worker, :normal}, 2_000
      narrow(ctx.role)
    after
      :sys.resume(store)
    end

    assert {:ok, ["id"]} = Task.await(read)
  end

  test "an expired request cannot start a cold load", ctx do
    store = start(ctx, max_role_loads: 1, role_load_timeout: 80, before_load_role: gate())
    :sys.suspend(store)

    try do
      assert {:error, :not_ready} = columns(ctx)
    after
      :sys.resume(store)
    end

    Store.poll(ctx.test)
    refute_received {:gated, _}
  end
end
