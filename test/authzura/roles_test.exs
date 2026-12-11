defmodule Authzura.RolesTest do
  use Authzura.CommittedCase

  alias Authzura.{Assignments, HasuraFixture, NativeFixture, Roles}
  alias Authzura.Model.Diagnostic
  alias Authzura.Parity.Fixture
  alias Authzura.Sources.Native
  alias Ecto.Multi

  @articles {"public", "articles"}
  @base %{
    table: @articles,
    operation: :select,
    columns: ["id", "title"],
    filter: %{"v" => 1, "where" => %{"is_published" => %{"eq" => true}}}
  }
  @grant %{@base | columns: ["id"], filter: %{"v" => 1, "where" => %{"id" => %{"lt" => 4}}}}
  @create [tenant: "org", name: "subset", base: "reader", permissions: [@grant], actor: "owner"]

  setup %{test: instance} do
    base = NativeFixture.system_role(Repo, "reader", [@base])

    start_supervised!(
      {Authzura,
       name: instance,
       repo: Repo,
       source: {Native, []},
       poll_interval: nil,
       tenant_session_variables: ["x-authzura-user-id"]}
    )

    :ok = Authzura.reload(instance)
    %{base: base}
  end

  test "a hidden column in a nested filter is refused before persistence", %{test: instance} do
    hidden = %{"internal_notes" => %{"eq" => "probe"}}
    denied = %{@grant | filter: %{"v" => 1, "where" => %{"not" => hidden}}}

    assert {:error, {:invalid_role, issues}} =
             Roles.create(instance, Keyword.put(@create, :permissions, [denied]))

    assert Enum.any?(issues, &match?(%Diagnostic{reason: {:unknown_field, "internal_notes"}}, &1))
    assert [] == Repo.query!("SELECT id FROM authzura.roles WHERE NOT is_system").rows
    assert [] == Repo.query!("SELECT id FROM authzura.audit_events").rows
  end

  test "duplicate permission keys cannot mask a denial", %{test: instance} do
    assert {:error, {:invalid_role, [_ | _]}} =
             Roles.create(instance, Keyword.put(@create, :permissions, [@grant, @grant]))
  end

  test "an assigned role narrows rows and columns", %{test: instance} do
    Fixture.seed!(Repo)
    assert {:ok, %{id: id, lock_version: version}} = Roles.create(instance, @create)
    assert version > 0
    identity = [tenant: "org", subject: {"user", "42"}]
    assert {:ok, _} = Assignments.grant(instance, identity ++ [role: id, actor: "owner"])
    assert {:ok, session} = Assignments.session(instance, identity)
    assert {:ok, [%{"id" => 2} = row]} = Authzura.all("articles", session, instance: instance)
    assert Map.keys(row) == ["id"]
  end

  test "two concurrent permission edits with the same lock version have one winner", %{
    test: instance
  } do
    {:ok, %{id: id, lock_version: version}} = Roles.create(instance, @create)

    tasks =
      for limit <- [1, 2] do
        Task.async(fn ->
          Roles.update(instance,
            id: id,
            lock_version: version,
            name: "subset",
            permissions: [Map.put(@grant, :row_limit, limit)],
            actor: "owner"
          )
        end)
      end

    assert [{:error, :stale}, {:ok, %{lock_version: updated}}] =
             tasks |> Task.await_many() |> Enum.sort()

    assert updated > version
  end

  test "delete cascades and audits each assignment", %{test: instance} do
    {:ok, %{id: id}} = Roles.create(instance, @create)

    for subject <- ["first", "second"],
        do: NativeFixture.assign(Repo, "org", {"user", subject}, id)

    assert {:ok, _} = Roles.delete(instance, id: id, actor: "remover")
    assert [] == Repo.query!("SELECT id FROM authzura.user_roles").rows
    assert [] == Repo.query!("SELECT id FROM authzura.roles WHERE NOT is_system").rows

    assert [["first"], ["second"], [nil]] ==
             Repo.query!(
               "SELECT subject_id FROM authzura.audit_events WHERE actor='remover' AND role_id=$1::text::uuid ORDER BY subject_id",
               [id],
               log: false,
               telemetry_event: nil
             ).rows
  end

  test "a tenant cannot use a system name or delete a system role", %{test: instance, base: base} do
    assert {:error, {:invalid_role, [_ | _]}} =
             Roles.create(instance, Keyword.put(@create, :name, "reader"))

    assert {:error, _} = Roles.delete(instance, id: base, actor: "owner")
    assert [["reader"]] == Repo.query!("SELECT name FROM authzura.roles").rows
  end

  test "copy_from_base preserves a caller's transaction after its first query", %{test: instance} do
    assert {:ok, [_], [_]} = expected = Roles.copy_from_base(instance, base: "reader")

    assert {:ok, :done} =
             Repo.transaction(fn ->
               Repo.query!("SELECT 1")
               assert ^expected = Roles.copy_from_base(instance, base: "reader")

               assert [[false]] =
                        Repo.query!("SELECT current_setting('transaction_read_only')::boolean").rows

               :done
             end)
  end

  test "copy_from_base reports and removes an exists clause", %{test: instance} do
    expr = %{"exists" => %{"table" => ["public", "articles"], "where" => %{"id" => %{"eq" => 2}}}}
    NativeFixture.system_role(Repo, "related", [%{@base | filter: %{"v" => 1, "where" => expr}}])
    :ok = Authzura.reload(instance)

    assert {:ok, [copy], [%Diagnostic{reason: :not_allowed_in_tenant_filter}]} =
             Roles.copy_from_base(instance, base: "related")

    refute inspect(copy) =~ "exists"

    assert {:ok, _} =
             Roles.create(instance, Keyword.merge(@create, base: "related", permissions: [copy]))
  end

  test "describe lists only select columns and configured session variables", %{test: instance} do
    assert {:ok, %{tables: [table]}} = Roles.describe(instance, base: "reader")
    assert table.table == @articles
    assert table.operations == [:select]
    assert Enum.sort(table.columns) == ["id", "title"]
    assert table.session_variables == ["x-hasura-user-id"]
  end

  test "a failing host multi rolls back the role and audit", %{test: instance} do
    multi = Roles.create(instance, Keyword.put(@create, :multi, Multi.new()))
    assert [{{:authzura_role, _}, _}, {{:authzura_audit, _}, _}] = Multi.to_list(multi)

    assert {:error, :host, :cancel, _} =
             Repo.transaction(Multi.run(multi, :host, fn _, _ -> {:error, :cancel} end))

    assert [] == Repo.query!("SELECT id FROM authzura.roles WHERE NOT is_system").rows
    assert [] == Repo.query!("SELECT id FROM authzura.audit_events").rows
  end

  test "every function checks the source before attempting work" do
    HasuraFixture.start_instance!(__MODULE__, Repo, HasuraFixture.metadata([]))

    for fun <- [
          &Roles.create/2,
          &Roles.update/2,
          &Roles.delete/2,
          &Roles.copy_from_base/2,
          &Roles.describe/2
        ] do
      assert {:error, :not_ready} = fun.(:missing_instance, [])
      assert {:error, :not_native} = fun.(__MODULE__, [])
    end
  end

  test "copy requires a matching system version and omits backend-only grants", %{test: instance} do
    Repo.transaction(fn ->
      Repo.query!("SET LOCAL authzura.system_write='on'")
      Repo.query!("UPDATE authzura.permissions SET backend_only=true")
    end)

    assert {:error, :stale_permissions} = Roles.copy_from_base(instance, base: "reader")
    :ok = Authzura.reload(instance)
    assert {:ok, [], _} = Roles.copy_from_base(instance, base: "reader")
  end

  test "wrong tenant cannot contend on another tenant's row lock", %{test: instance} do
    {:ok, %{id: id}} = Roles.create(instance, @create)

    Repo.transaction(fn ->
      Repo.query!("SELECT id FROM authzura.roles WHERE NOT is_system FOR UPDATE")
      task = Task.async(fn -> Roles.delete(instance, id: id, tenant: "wrong") end)
      assert {:ok, {:error, :forbidden}} = Task.yield(task, 500)
    end)
  end

  test "deletion audit preserves exact stored numeric values", %{test: instance} do
    {:ok, %{id: id}} = Roles.create(instance, @create)

    Repo.query!(
      "UPDATE authzura.permissions SET filter=jsonb_set(filter,'{where,id,lt}', '1.0000000000000000001') WHERE role_id=$1::text::uuid",
      [id],
      log: false,
      telemetry_event: nil
    )

    assert {:ok, _} = Roles.delete(instance, id: id, actor: "delete")

    assert [[true]] =
             Repo.query!(
               "SELECT before #> '{permissions,0,filter,where,id,lt}' = '1.0000000000000000001'::jsonb FROM authzura.audit_events WHERE actor='delete'"
             ).rows
  end
end
