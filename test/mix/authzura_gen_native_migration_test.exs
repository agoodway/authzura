defmodule Mix.Tasks.Authzura.Gen.NativeMigrationTest do
  use Authzura.CommittedCase

  alias Authzura.{MigrationHelpers, NativeFixture}
  alias Authzura.Native.Migration.Runner
  alias Igniter.Test
  alias Mix.Tasks.Authzura.Gen.NativeMigration, as: Generator

  @table {"public", "articles"}
  @permission {:permission, "reader", @table, :select}

  setup do
    grant = %{table: @table, operation: :select, columns: ["id", "title"], row_limit: 5}
    %{id: NativeFixture.system_role(Repo, "reader", [grant])}
  end

  defp generate(flags) do
    args = ["change_native", "--repo", "Authzura.Test.Repo" | flags]
    Igniter.compose_task(Test.test_project(), Generator, args)
  end

  defmodule Install do
    use Ecto.Migration
    alias Authzura.Native.Schema

    def up, do: Schema.up(prefix: "other-policy", version: 1)
    def down, do: Schema.down(prefix: "other-policy", version: 0, force: true)
  end

  test "prefill, drop and reversal stay in the selected native schema", %{id: default} do
    :ok = MigrationHelpers.up(Repo, {1, Install})

    try do
      opts = [prefix: "other-policy"]
      role = {:role, "reader"}
      id = "68b09983-f080-4ac0-b112-d792a19bb1ff"

      steps = [
        {role, from: :absent, to: %{"id" => id}},
        {{:tracked_table, @table}, from: :absent, to: %{}},
        {@permission,
         from: :absent,
         to: %{"columns" => ["id"], "filter" => %{"v" => 1, "where" => %{"and" => []}}}}
      ]

      assert {:ok, :ok} = Repo.transaction(fn -> Runner.run(Repo, steps, :up, opts) end)
      project = generate(["--role", "reader", "--drop", "--prefix", "other-policy"])
      migration = MigrationHelpers.compile_created!(project, Repo)
      :ok = MigrationHelpers.up(Repo, migration)
      assert :absent = Runner.fetch(Repo, role, opts)
      assert %{"id" => ^default} = Runner.fetch(Repo, role)
      :ok = MigrationHelpers.down(Repo, migration)
      assert %{"id" => ^id} = Runner.fetch(Repo, role, opts)
      assert %{"columns" => ["id"]} = Runner.fetch(Repo, @permission, opts)
    after
      MigrationHelpers.down(Repo, {1, Install})
    end
  end

  test "prefills from with the current permission including its exact filter" do
    before = Runner.fetch(Repo, @permission)
    project = generate(["--permission", "reader:public.articles:select"])
    assert [{_, body}] = MigrationHelpers.created_migrations(project)
    assert body =~ "use Authzura.Native.Migration"
    assert body =~ ~s("columns" => ["id", "title"])
    assert body =~ ~s("row_limit" => 5)
    assert body =~ ~s("where" =>)
    refute body =~ "from: :absent"
    migration = MigrationHelpers.compile_created!(project, Repo)
    assert :ok = MigrationHelpers.up(Repo, migration)
    assert before == Runner.fetch(Repo, @permission)
    assert :ok = MigrationHelpers.down(Repo, migration)
    assert before == Runner.fetch(Repo, @permission)
  end

  test "drop includes the permission and restores the original role ID on rollback", %{id: id} do
    before = Runner.fetch(Repo, @permission)
    project = generate(["--role", "reader", "--drop"])
    assert [{_, body}] = MigrationHelpers.created_migrations(project)
    assert body =~ id
    assert body =~ ":permission"
    migration = MigrationHelpers.compile_created!(project, Repo)
    assert :ok = MigrationHelpers.up(Repo, migration)
    assert :absent = Runner.fetch(Repo, {:role, "reader"})
    assert :ok = MigrationHelpers.down(Repo, migration)
    assert %{"id" => ^id} = Runner.fetch(Repo, {:role, "reader"})
    assert before == Runner.fetch(Repo, @permission)
  end

  test "table drops include grants before the tracked table exactly once" do
    project =
      generate([
        "--table",
        "public.articles",
        "--permission",
        "reader:public.articles:select",
        "--drop"
      ])

    assert [{_, body}] = MigrationHelpers.created_migrations(project)
    assert [_, rest] = String.split(body, ":permission")
    assert rest =~ ":tracked_table"
  end

  test "absent relationship and malformed addresses" do
    project = generate(["--relationship", "public.articles:object:author"])
    assert [{_, body}] = MigrationHelpers.created_migrations(project)
    assert body =~ "from: :absent"

    for {flag, value} <- [
          {"--permission", "reader:public.users:merge"},
          {"--table", "users"},
          {"--relationship", "public.users:bad:author"}
        ] do
      assert_raise Mix.Error, fn -> generate([flag, value]) end
    end
  end

  test "drop of a missing role refuses without writing an invalid migration" do
    project = generate(["--role", "missing", "--drop"])
    assert project.issues != []
    assert [] = MigrationHelpers.created_migrations(project)
  end
end
