defmodule Authzura.Sources.NativeTest do
  use Authzura.CommittedCase

  import ExUnit.CaptureLog

  alias Authzura.Model.{Diagnostic, Permission, Relationship}
  alias Authzura.{NativeFixture, Session, Store}
  alias Authzura.Parity.Fixture
  alias Authzura.Sources.Native

  @articles {"public", "articles"}
  @grant %{
    table: @articles,
    operation: :select,
    columns: ["id", "title"],
    filter: %{"v" => 1, "where" => %{"id" => %{"gt" => 1}}},
    row_limit: 2,
    root_fields: ["select"]
  }

  test "runtime prefixes follow the installer restrictions" do
    for prefix <- ["policy$", "a--SPLIT--b", <<0>>, "", String.duplicate("p", 64), nil] do
      assert_raise ArgumentError, "invalid native schema prefix", fn ->
        Native.config(repo: Repo, prefix: prefix)
      end
    end
  end

  test "a database without the native tables says how to install them", %{test: instance} do
    log =
      capture_log(fn ->
        start_supervised!(
          {Authzura,
           name: instance,
           repo: Repo,
           source: {Native, prefix: "not_installed"},
           poll_interval: nil}
        )

        assert {:error, :native_schema_not_installed} = Authzura.reload(instance)
      end)

    assert log =~ "Authzura.Native.Schema.up/1"
    assert log =~ "Authzura.Sources.Hasura"

    assert %{ready?: false, last_error: :native_schema_not_installed} =
             Authzura.status(instance)
  end

  test "invalid role IDs cannot spoil a mixed version lookup" do
    base = reader()
    id = NativeFixture.tenant_role(Repo, "a", "subset", base, [@grant])
    opts = [repo: Repo]
    assert {:ok, snapshot} = Native.load(opts)
    assert {:error, :not_found} = Native.load_role(opts, "missing", snapshot)
    assert {:ok, %{^id => _} = versions} = Native.role_versions(opts, [id, "missing"])
    assert map_size(versions) == 1
  end

  test "system policy loads by role id and excludes tenant policy" do
    id = reader()
    NativeFixture.tenant_role(Repo, "a", "reader_subset", id, [@grant])
    assert {:ok, snapshot} = Native.load(repo: Repo)
    assert snapshot.roles == %{id => %{name: "reader", system?: true}}

    assert [
             {{^id, @articles, :select},
              %Permission{
                role: ^id,
                status: :ok,
                columns: ["id", "title"],
                limit: 2,
                root_fields: [:select],
                filter: {:compare, "id", :gt, {:literal, 1}}
              }}
           ] = Map.to_list(snapshot.permissions)
  end

  test "a number below the float range denies only its permission, without the value" do
    id = reader()
    tiny = NativeFixture.system_role(Repo, "tiny", [@grant])

    system_sql("""
    UPDATE authzura.permissions SET filter = '{"v":1,"where":{"id":{"gt":1e-310}}}'::jsonb
    WHERE role_id = '#{tiny}'::uuid
    """)

    assert {:ok, snapshot} = Native.load(repo: Repo)
    assert %Permission{status: :ok} = snapshot.permissions[{id, @articles, :select}]

    assert %Permission{status: {:denied, [%Diagnostic{role: ^tiny} = diagnostic]}} =
             snapshot.permissions[{tiny, @articles, :select}]

    refute inspect(diagnostic) =~ "310"
  end

  test "relationships, tracked tables and functions survive without grants" do
    reader()
    system_sql("INSERT INTO authzura.tracked_tables VALUES ('public','users')")

    system_sql("""
    INSERT INTO authzura.relationships
    VALUES ('public','articles','author','object','public','users','{author_id}','{id}')
    """)

    system_sql("INSERT INTO authzura.tracked_functions VALUES ('public','search')")
    assert {:ok, snapshot} = Native.load(repo: Repo)

    assert %Relationship{
             kind: :object,
             mapping: [{"author_id", "id"}],
             target: {"public", "users"}
           } =
             snapshot.tables[@articles].relationships["author"]

    assert snapshot.functions[{"public", "search"}] == MapSet.new()
  end

  test "unknown operator and missing filter each deny the grant" do
    id =
      NativeFixture.system_role(Repo, "reader", [
        %{@grant | filter: %{"v" => 1, "where" => %{"id" => %{"ov" => 2}}}}
      ])

    assert {:ok, snapshot} = Native.load(repo: Repo)

    assert {:denied, [%Diagnostic{severity: :deny, reason: {:unknown_operator, "ov"}} = diag]} =
             snapshot.permissions[{id, @articles, :select}].status

    assert diag in snapshot.diagnostics
    system_sql("UPDATE authzura.permissions SET filter = NULL")
    assert {:ok, snapshot} = Native.load(repo: Repo)
    assert {:denied, [_ | _]} = snapshot.permissions[{id, @articles, :select}].status
  end

  test "a stored decimal that would round cannot broaden a grant" do
    ref = {"public", "users"}
    id = NativeFixture.system_role(Repo, "reader", [%{@grant | table: ref, columns: ["id"]}])

    system_sql(
      ~s|UPDATE authzura.permissions SET filter='{"v":1,"where":{"salary":{"gt":1.0000000000000001}}}'|
    )

    assert {:ok, snapshot} = Native.load(repo: Repo)
    assert {:denied, [_ | _]} = snapshot.permissions[{id, ref, :select}].status
  end

  test "current transaction requires the same data repo and retries must be bounded" do
    assert_raise ArgumentError, fn -> Native.load(repo: Repo, max_retries: "3") end

    Repo.transaction(fn ->
      assert_raise ArgumentError, fn ->
        Native.load_current_transaction(repo: Repo, data_repo: OtherRepo)
      end
    end)
  end

  test "version is stable and changes on edits even after counter reuse" do
    reader()
    system_sql("UPDATE authzura.policy_versions SET version=1")
    assert {:ok, %{version: {{1, digest}, fingerprint} = initial}} = Native.load(repo: Repo)
    assert is_binary(digest)
    assert {:ok, ^initial, cache} = Native.version([repo: Repo], nil)
    assert {:ok, ^initial, _} = Native.version([repo: Repo], cache)
    system_sql("UPDATE authzura.permissions SET row_limit=1")
    assert {:ok, {{2, changed}, ^fingerprint}, _} = Native.version([repo: Repo], cache)
    refute changed == digest
    system_sql("UPDATE authzura.policy_versions SET version=1")
    assert {:ok, {{1, ^changed}, ^fingerprint}, _} = Native.version([repo: Repo], cache)
  end

  test "a tenant edit does not affect the system version" do
    id = reader()
    assert {:ok, version, cache} = Native.version([repo: Repo], nil)
    NativeFixture.tenant_role(Repo, "a", "reader_subset", id, [@grant])
    assert {:ok, ^version, _} = Native.version([repo: Repo], cache)
  end

  test "load_current_transaction sees uncommitted rows" do
    assert {:error, :done} =
             Repo.transaction(fn ->
               id = reader()
               assert {:ok, snapshot} = Native.load_current_transaction(repo: Repo)
               assert snapshot.roles[id].name == "reader"
               Repo.rollback(:done)
             end)
  end

  test "split repositories retry changed policy and stop at max_retries" do
    id = reader()
    opts = [repo: Repo, data_repo: OtherRepo, max_retries: 1]

    change_once = fn
      0 -> system_sql("UPDATE authzura.permissions SET row_limit=4")
      _ -> :ok
    end

    assert {:ok, snapshot} = Native.load([before_verify: change_once] ++ opts)
    assert snapshot.permissions[{id, @articles, :select}].limit == 4

    change_always = fn _ ->
      system_sql("UPDATE authzura.permissions SET row_limit=row_limit+1")
    end

    assert {:error, :unstable_source} = Native.load([before_verify: change_always] ++ opts)
  end

  test "admin bypass resolves system role and caller filters cannot distinguish hidden columns",
       %{test: instance} do
    Fixture.seed!(Repo)
    reader()
    NativeFixture.system_role(Repo, "root", [])

    start_supervised!(
      {Authzura,
       name: instance,
       repo: Repo,
       source: {Native, []},
       assignments: :claims,
       admin_role: "root",
       tenant_session_variables: ["x-authzura-user-id"]}
    )

    assert :ok = Authzura.reload(instance)

    assert {:ok, %{source: Native, opts: opts, assignments: :claims}} =
             Store.source_config(instance)

    assert opts[:repo] == Repo
    assert opts[:tenant_session_variables] == ["x-hasura-user-id"]
    assert {:ok, root} = Session.new(%{}, default_role: "root")
    assert {:ok, rows} = Authzura.all("articles", root, instance: instance, columns: ["id"])
    assert Enum.sort(Enum.map(rows, & &1["id"])) == [1, 2, 3, 4]
    assert {:ok, user} = Session.new(%{}, default_role: "reader")

    for col <- ["internal_notes", "does_not_exist"] do
      input = %{"filter" => %{col => %{"eq" => "probe"}}}

      assert {:error, {:forbidden_columns, [^col]}} =
               Authzura.all_input("articles", user, input, instance: instance)
    end
  end

  defp reader, do: NativeFixture.system_role(Repo, "reader", [@grant])

  defp system_sql(sql) do
    {:ok, _} =
      Repo.transaction(fn ->
        Repo.query!("SET LOCAL authzura.system_write = 'on'", [],
          log: false,
          telemetry_event: nil
        )

        Repo.query!(sql, [], log: false, telemetry_event: nil)
      end)
  end
end
