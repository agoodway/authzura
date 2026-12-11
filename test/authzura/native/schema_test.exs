defmodule Authzura.Native.SchemaTest do
  use Authzura.CommittedCase

  alias Authzura.{FixtureSchema, MigrationHelpers}
  alias Authzura.Migration.Error
  alias Authzura.Native.Schema

  defmodule Install do
    use Ecto.Migration

    def up, do: Schema.up(prefix: "rollback_test", version: 1)
    def down, do: Schema.down(prefix: "rollback_test", version: 0)
  end

  defmodule PendingAudit do
    use Ecto.Migration

    def down do
      execute("INSERT INTO rollback_test.audit_events (kind) VALUES ('rollback')")
      Schema.down(prefix: "rollback_test", version: 0)
    end
  end

  defmodule RepeatableRead do
    use Ecto.Migration

    def down do
      repo().query!("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
      Schema.down(prefix: "rollback_test", version: 0)
    end
  end

  defmodule Force do
    use Ecto.Migration

    def down, do: Schema.down(prefix: "rollback_test", version: 0, force: true)
  end

  setup do
    guarded(fn ->
      system("base")
      query("INSERT INTO authzura.tracked_tables VALUES ('public','articles')")
    end)

    :ok
  end

  test "system role has no tenant and no base" do
    for {tenant, base} <- [{"a", nil}, {nil, "base"}] do
      refused(:check_violation, fn -> guarded(fn -> role("bad", tenant, base, true) end) end)
    end
  end

  test "base must be a system role" do
    tenant()
    refused(:foreign_key_violation, fn -> role("nested", "a", "reader", false) end)
  end

  test "base delete restricted" do
    tenant()
    refused(:restrict_violation, fn -> guarded(fn -> delete("base") end) end)
  end

  test "tenant_id and is_system immutable" do
    tenant()

    for set <- ["tenant_id = 'b'", "is_system = true, tenant_id = NULL, base_role_id = NULL"] do
      refused(:raise_exception, fn ->
        guarded(fn -> query("UPDATE authzura.roles SET #{set} WHERE name='reader'") end)
      end)
    end
  end

  test "tenant role may not take a system name" do
    refused(:raise_exception, fn -> tenant("base") end)
  end

  test "system role may not take a tenant name" do
    tenant()
    refused(:raise_exception, fn -> guarded(fn -> system("reader") end) end)
  end

  test "cross-tenant assignment refused" do
    tenant()
    refused(:raise_exception, fn -> assign("reader") end)
    assert assign("base").num_rows == 1
  end

  test "version rows upserted per partition" do
    id = tenant()
    key = "role:" <> id
    before = version("system")
    assert version(key) == 1
    permission("reader")
    assert version(key) == 2
    assert version("system") == before
    guarded(fn -> permission("base") end)
    assert version("system") == before + 1
    assert version(key) == 2
  end

  test "moving a permission bumps both partitions" do
    source = tenant()
    target = tenant("editor")
    permission("reader")
    query("UPDATE authzura.permissions SET role_id=$1::text::uuid", [target])
    assert version("role:" <> source) == 3
    assert version("role:" <> target) == 2
  end

  test "system rows need the write guard" do
    refused(:raise_exception, fn -> system("editor") end)
    guarded(fn -> system("editor") end)
    tenant()
    refused(:raise_exception, fn -> permission("base") end)
    permission("reader")
  end

  test "relationships columns paired" do
    refused(:check_violation, fn ->
      guarded(fn ->
        query("""
        INSERT INTO authzura.relationships
        (table_schema,table_name,name,kind,target_schema,target_table,local_columns,remote_columns)
        VALUES ('public','articles','related','object','public','articles','{id}','{a,b}')
        """)
      end)
    end)
  end

  test "filter format enforced shallowly" do
    tenant()
    permission("reader")
    refused(:check_violation, fn -> query("UPDATE authzura.permissions SET filter='{}'") end)
  end

  test "invalid targets cannot bypass the rollback guard" do
    assert_raise ArgumentError, fn -> Schema.down(version: -1) end
    assert_raise ArgumentError, fn -> Schema.up(version: 0) end
  end

  test "down refuses stale snapshots", do: assert_refused_down(RepeatableRead)
  test "down checks pending audit writes", do: assert_refused_down(PendingAudit)

  defp assert_refused_down(module) do
    :ok = MigrationHelpers.up(Repo, {1, Install})

    try do
      assert %Error{kind: :would_drop_policy} =
               assert_raise(Error, fn -> MigrationHelpers.down(Repo, {1, module}) end)
    after
      MigrationHelpers.down(Repo, {1, Force})
    end
  end

  test "down protects tracked objects even before a role exists" do
    :ok = MigrationHelpers.up(Repo, {1, Install})

    try do
      guarded(fn ->
        query("INSERT INTO rollback_test.tracked_tables VALUES ('public','articles')")
      end)

      assert %Error{kind: :would_drop_policy} =
               assert_raise(Error, fn -> MigrationHelpers.down(Repo, {1, Install}) end)
    after
      if query("SELECT to_regclass('rollback_test.roles')").rows != [[nil]] do
        MigrationHelpers.down(Repo, {1, Force})
      end
    end
  end

  test "down refuses with policy data unless forced" do
    migration = {1, Install}
    :ok = MigrationHelpers.up(Repo, migration)

    try do
      guarded(fn ->
        query("INSERT INTO rollback_test.roles (name,is_system) VALUES ('base',true)")
      end)

      assert %Error{kind: :would_drop_policy} =
               assert_raise(Error, fn -> MigrationHelpers.down(Repo, migration) end)
    after
      :ok = MigrationHelpers.down(Repo, {1, Force})
    end

    assert query("SELECT to_regclass('rollback_test.roles')").rows == [[nil]]
  end

  test "truncating system policy requires the guard and invalidates the system version" do
    :ok = MigrationHelpers.up(Repo, {1, Install})

    try do
      for table <-
            ~w(roles permissions relationships tracked_tables tracked_functions function_permissions) do
        refused(:raise_exception, fn -> query("TRUNCATE rollback_test.#{table} CASCADE") end)
      end

      guarded(fn -> query("TRUNCATE rollback_test.permissions") end)

      assert [[1]] =
               query("SELECT version FROM rollback_test.policy_versions WHERE partition='system'").rows
    after
      MigrationHelpers.down(Repo, {1, Force})
    end
  end

  test "truncate cleans native tables" do
    tenant()
    FixtureSchema.truncate(Repo)
    assert query("SELECT * FROM authzura.roles").rows == []
    assert query("SELECT * FROM authzura.policy_versions").rows == []
  end

  test "cascade delete needs no guard" do
    id = tenant()
    permission("reader")
    delete("reader")
    assert version("role:" <> id) == 4
    assert query("SELECT * FROM authzura.permissions").rows == []
  end

  test "rename is checked" do
    tenant()

    refused(:raise_exception, fn ->
      query("UPDATE authzura.roles SET name='base' WHERE name='reader'")
    end)
  end

  test "name check refuses repeatable read" do
    refused(:raise_exception, fn ->
      Repo.transaction(fn ->
        query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
        tenant()
      end)
    end)
  end

  test "trigger functions pin search_path" do
    configs =
      query("SELECT proconfig FROM pg_proc WHERE pronamespace='authzura'::regnamespace").rows

    assert [_, _, _, _, _ | _] = configs
    for [config] <- configs, do: assert("search_path=pg_catalog, pg_temp" in config)
  end

  test "concurrent same-name inserts serialise" do
    parent = self()

    first =
      Task.async(fn ->
        guarded(fn ->
          system("support")
          send(parent, :reserved)
          assert_receive :commit, 5_000
        end)
      end)

    assert_receive :reserved

    second =
      Task.async(fn ->
        refused(:raise_exception, fn ->
          Repo.transaction(fn ->
            %{rows: [[pid]]} = query("SELECT pg_backend_pid()")
            send(parent, {:inserting, pid})
            tenant("support")
          end)
        end)
      end)

    assert_receive {:inserting, pid}
    assert_blocked(pid, 200)
    send(first.pid, :commit)
    Task.await(first)
    Task.await(second)
    assert query("SELECT is_system FROM authzura.roles WHERE name='support'").rows == [[true]]
  end

  defp assert_blocked(_, 0), do: flunk("second insert never waited on the role name")

  defp assert_blocked(pid, attempts) do
    sql =
      "SELECT EXISTS (SELECT FROM pg_locks WHERE pid=$1 AND locktype='advisory' AND NOT granted)"

    unless query(sql, [pid]).rows == [[true]] do
      Process.sleep(5)
      assert_blocked(pid, attempts - 1)
    end
  end

  defp refused(code, fun) do
    assert %{postgres: %{code: ^code}} = assert_raise(Postgrex.Error, fun)
  end

  defp guarded(fun) do
    {:ok, result} =
      Repo.transaction(fn ->
        query("SET LOCAL authzura.system_write = 'on'")
        fun.()
      end)

    result
  end

  defp system(name), do: role(name, nil, nil, true)
  defp tenant(name \\ "reader"), do: role(name, "a", "base", false)

  defp role(name, tenant, base, system?) do
    %{rows: [[id]]} =
      query(
        """
        INSERT INTO authzura.roles (name,tenant_id,base_role_id,is_system)
        VALUES ($1,$2,(SELECT id FROM authzura.roles WHERE name=$3),$4) RETURNING id::text
        """,
        [name, tenant, base, system?]
      )

    id
  end

  defp permission(name) do
    query(
      """
      INSERT INTO authzura.permissions (role_id,table_schema,table_name,operation,columns)
      SELECT id,'public','articles','select','{id}' FROM authzura.roles WHERE name=$1
      """,
      [name]
    )
  end

  defp assign(name) do
    query(
      """
      INSERT INTO authzura.user_roles (tenant_id,subject_id,role_id)
      SELECT 'b','1',id FROM authzura.roles WHERE name=$1
      """,
      [name]
    )
  end

  defp delete(name), do: query("DELETE FROM authzura.roles WHERE name=$1", [name])

  defp version(key) do
    %{rows: [[counter]]} =
      query("SELECT version FROM authzura.policy_versions WHERE partition=$1", [key])

    counter
  end

  defp query(sql, params \\ []), do: Repo.query!(sql, params, log: false, telemetry_event: nil)
end
