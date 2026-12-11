defmodule Authzura.Native.MigrationTest do
  use Authzura.CommittedCase

  alias Authzura.Migration.Error
  alias Authzura.{MigrationHelpers, NativeFixture}
  alias Authzura.Native.Migration.Runner
  alias Ecto.UUID

  @role {:role, "reader"}
  @table {:tracked_table, {"public", "articles"}}
  @permission {:permission, "reader", {"public", "articles"}, :select}
  @relationship {:relationship, {"public", "articles"}, :object, "author"}
  @mapping %{
    "target_schema" => "public",
    "target_table" => "users",
    "local_columns" => ["author_id"],
    "remote_columns" => ["id"]
  }

  defp run(steps, direction \\ :up) do
    {:ok, _} = Repo.transaction(fn -> Runner.run(Repo, steps, direction) end)
    :ok
  end

  defp create(address, value), do: {address, from: :absent, to: value}
  defp drop(address), do: {address, from: Runner.fetch(Repo, address), to: :absent}

  defp reader do
    NativeFixture.system_role(Repo, "reader", [
      %{table: {"public", "articles"}, operation: :select, columns: ["id", "title"]}
    ])
  end

  defp refused(kind, fun) do
    assert %Error{kind: ^kind} = assert_raise(Error, fun)
  end

  test "up and down restore exact stored rows including the role id" do
    id = reader()
    addresses = [@permission, @role, @table]
    steps = Enum.map(addresses, &drop/1)
    run(steps)
    for address <- addresses, do: assert(Runner.fetch(Repo, address) == :absent)
    run(steps, :down)
    assert Enum.map(addresses, &drop/1) == steps
    assert %{"id" => ^id} = Runner.fetch(Repo, @role)
  end

  test "a later mismatch leaves all rows unchanged" do
    reader()
    role = Runner.fetch(Repo, @role)
    permission = Runner.fetch(Repo, @permission)

    steps = [
      drop(@permission),
      {@role, from: Map.put(role, "description", "mismatch"), to: :absent}
    ]

    refused(:mismatch, fn -> run(steps) end)
    assert Runner.fetch(Repo, @role) == role
    assert Runner.fetch(Repo, @permission) == permission
  end

  test "a role assignment blocks a drop on up" do
    id = NativeFixture.system_role(Repo, "reader", [])
    NativeFixture.assign(Repo, "org", {"user", "one"}, id)
    refused(:has_dependents, fn -> run([drop(@role)]) end)
    assert [[1]] = Repo.query!("SELECT count(*) FROM authzura.user_roles").rows
  end

  test "a later grant blocks rollback of a creation" do
    id = UUID.generate()
    steps = [create(@role, %{"id" => id})]
    run(steps)
    NativeFixture.assign(Repo, "org", {"user", "one"}, id)
    refused(:has_dependents, fn -> run(steps, :down) end)
    assert %{"id" => ^id} = Runner.fetch(Repo, @role)
  end

  test "a derived role prevents a drop and reserves its own name" do
    id = NativeFixture.system_role(Repo, "reader", [])
    NativeFixture.tenant_role(Repo, "org", "subset", id, [])
    refused(:has_dependents, fn -> run([drop(@role)]) end)
    assert_raise Error, fn -> run([create({:role, "subset"}, %{"id" => UUID.generate()})]) end
  end

  test "a tracked table or role with permissions cannot be dropped implicitly" do
    reader()
    for address <- [@table, @role], do: refused(:has_dependents, fn -> run([drop(address)]) end)
    assert %{"columns" => ["id", "title"]} = Runner.fetch(Repo, @permission)
  end

  test "a transition validates the final partition and rejects the same invalid intermediate state alone" do
    filter = %{"v" => 1, "where" => %{"author" => %{"id" => %{"eq" => 1}}}}

    steps = [
      create(@role, %{"id" => UUID.generate()}),
      create(@table, %{}),
      create({:tracked_table, {"public", "users"}}, %{}),
      create(@permission, %{"columns" => ["id"], "filter" => filter})
    ]

    assert_raise Error, fn -> run(steps) end
    assert Runner.fetch(Repo, @role) == :absent
    run(steps ++ [create(@relationship, @mapping)])
    assert %{"filter" => ^filter} = Runner.fetch(Repo, @permission)
  end

  test "all imported helpers work in change/0 and reverse through Ecto" do
    defmodule Policy do
      use Ecto.Migration
      use Authzura.Native.Migration

      def change do
        replace_role("reader",
          from: :absent,
          to: %{"id" => "04799932-fb00-401e-83e1-6db8b46391e3"}
        )

        replace_tracked_table("public.users", from: :absent, to: %{})
        replace_tracked_table({"public", "articles"}, from: :absent, to: %{})

        replace_relationship("public.articles", :object, "author",
          from: :absent,
          to: %{
            "target_schema" => "public",
            "target_table" => "users",
            "local_columns" => ["author_id"],
            "remote_columns" => ["id"]
          }
        )

        replace_permission("reader", "public.articles", :select,
          from: :absent,
          to: %{"columns" => ["id"], "filter" => %{"v" => 1, "where" => %{"and" => []}}}
        )

        replace_tracked_function({"public", "search"}, from: :absent, to: %{})
        replace_function_permission("public.search", "reader", from: :absent, to: %{})
        transition([{{:tracked_table, "public.comments"}, from: :absent, to: %{}}])
      end
    end

    version = System.unique_integer([:positive, :monotonic])
    on_exit(fn -> MigrationHelpers.forget_versions!(Repo, version, version + 1) end)
    migration = {version, Policy}
    assert :ok = MigrationHelpers.up(Repo, migration)
    assert Runner.fetch(Repo, @relationship) == @mapping
    assert Runner.fetch(Repo, {:function_permission, {"public", "search"}, "reader"}) == %{}
    assert :ok = MigrationHelpers.down(Repo, migration)

    for address <- [
          @role,
          @table,
          @permission,
          @relationship,
          {:tracked_function, {"public", "search"}}
        ],
        do: assert(Runner.fetch(Repo, address) == :absent)
  end

  test "a denied write refuses the whole transition even with warning severity" do
    ref = {"public", "opaque_values"}

    grant = %{
      "columns" => ["label"],
      "filter" => %{"v" => 1, "where" => %{"and" => []}},
      "presets" => %{"v" => 1, "set" => %{"spot" => %{"session" => "point"}}}
    }

    refused(:denied, fn ->
      run([
        create(@role, %{"id" => UUID.generate()}),
        create({:tracked_table, ref}, %{}),
        create({:permission, "reader", ref, :update}, grant)
      ])
    end)

    assert :absent = Runner.fetch(Repo, @role)
  end

  test "explicit null generated values are refused" do
    refused(:invalid_value, fn ->
      run([create(@role, %{"id" => UUID.generate(), "inserted_at" => nil})])
    end)
  end

  test "role timestamps and internal permission IDs vary across installations" do
    reader()
    role = Runner.fetch(Repo, @role)
    perm = Runner.fetch(Repo, @permission)

    steps = [
      {@permission, from: perm, to: Map.put(perm, "row_limit", 1)},
      {@role, from: role, to: %{role | "description" => "changed"}}
    ]

    Repo.transaction(fn ->
      Repo.query!("SET LOCAL authzura.system_write='on'")
      Repo.query!("UPDATE authzura.roles SET updated_at=updated_at + interval '1 day'")
      Repo.query!("UPDATE authzura.permissions SET id=gen_random_uuid()")
    end)

    local = Enum.map([@role, @permission], &Runner.fetch(Repo, &1))
    run(steps)
    run(steps, :down)
    assert local == Enum.map([@role, @permission], &Runner.fetch(Repo, &1))
  end
end
