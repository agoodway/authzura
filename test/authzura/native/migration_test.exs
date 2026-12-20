defmodule Authzura.Native.MigrationTest do
  use Authzura.CommittedCase

  alias Authzura.{HasuraFixture, MigrationHelpers, NativeFixture}
  alias Authzura.Migration.Error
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

  describe "role ids within a transition" do
    alias Authzura.Native.Policy.Rows
    alias Authzura.Sources.Native

    @filter %{"v" => 1, "where" => %{"and" => []}}
    @ops ~w(select insert update delete)a

    # Delegates to the test repo and records the statements run in the caller.
    defmodule StatementRepo do
      @moduledoc false
      alias Authzura.Test.Repo

      defdelegate config, to: Repo
      defdelegate in_transaction?, to: Repo
      defdelegate all(queryable, opts), to: Repo

      def query(sql, params \\ [], opts \\ []), do: record(sql) && Repo.query(sql, params, opts)
      def query!(sql, params, opts), do: record(sql) && Repo.query!(sql, params, opts)

      def statements, do: :lists.reverse(Process.get(:statement_repo, []))

      defp record(sql),
        do: Process.put(:statement_repo, [sql | Process.get(:statement_repo, [])]) || true
    end

    # Statements that read stored roles without locking them.
    defp unlocked_role_reads(steps) do
      Process.put(:statement_repo, [])

      {:error, :done} =
        Repo.transaction(fn ->
          Runner.run(StatementRepo, steps, :up)
          Repo.rollback(:done)
        end)

      Enum.count(StatementRepo.statements(), fn sql ->
        sql =~ ~r/FROM \S*\.roles\b/ and not (sql =~ "FOR UPDATE")
      end)
    end

    defp tracked(names),
      do: for(name <- names, do: create({:tracked_table, {"public", name}}, %{}))

    defp permissions(role, names) do
      for name <- names, op <- @ops do
        create({:permission, role, {"public", name}, op}, operation_value(op))
      end
    end

    defp operation_value(:select), do: %{"columns" => ["id"], "filter" => @filter}
    defp operation_value(:update), do: operation_value(:select)
    defp operation_value(:delete), do: %{"columns" => [], "filter" => @filter}
    defp operation_value(:insert), do: %{"columns" => ["id"], "check" => @filter}

    # Real tables, created after their cleanup is registered.
    defp tables!(count) do
      names = for n <- 1..count, do: "lock_ids_#{n}"
      drop = fn -> for name <- names, do: Repo.query!("DROP TABLE IF EXISTS public.#{name}") end
      on_exit(drop)
      drop.()
      for name <- names, do: Repo.query!("CREATE TABLE public.#{name} (id int PRIMARY KEY)")
      names
    end

    defp stored_role_ids, do: Repo.query!("SELECT role_id::text FROM authzura.permissions").rows

    test "lock_system_roles/2 returns each locked role id by name" do
      id = NativeFixture.system_role(Repo, "reader", [])
      other = NativeFixture.system_role(Repo, "writer", [])

      assert {:ok, %{"reader" => ^id, "writer" => ^other} = ids} =
               Repo.transaction(fn ->
                 Rows.lock_system_roles(Native.config(repo: Repo), ["reader", "writer", "none"])
               end)

      assert map_size(ids) == 2
    end

    test "the number of unlocked role reads does not grow with the permissions" do
      names = tables!(50)
      few = tracked(Enum.take(names, 1)) ++ permissions("reader", Enum.take(names, 1))
      many = tracked(names) ++ permissions("reader", names)

      id = UUID.generate()

      counts =
        for steps <- [few, many] do
          unlocked_role_reads([create(@role, %{"id" => id}) | steps])
        end

      assert [same, same] = counts
    end

    test "permissions of an existing role use its locked id" do
      id = NativeFixture.system_role(Repo, "reader", [])
      names = tables!(2)
      run(tracked(names) ++ permissions("reader", names))
      assert stored_role_ids() == List.duplicate([id], 8)
    end

    test "a permission of a role missing from the transition is refused" do
      names = tables!(1)
      refused(:missing_parent, fn -> run(tracked(names) ++ permissions("ghost", names)) end)
    end

    test "a function grant to a role created in the same transition uses its id" do
      id = UUID.generate()

      run([
        create({:role, "caller"}, %{"id" => id}),
        create({:tracked_function, {"public", "search"}}, %{}),
        create({:function_permission, {"public", "search"}, "caller"}, %{})
      ])

      assert [[^id]] =
               Repo.query!("SELECT role_id::text FROM authzura.function_permissions").rows
    end

    test "a rename through a removal and an insert gives each permission the current id, and rolls back" do
      old =
        NativeFixture.system_role(Repo, "reader", [
          %{table: {"public", "articles"}, operation: :select, columns: ["id", "title"]}
        ])

      new = UUID.generate()
      open = operation_value(:select)

      steps = [
        drop(@permission),
        drop(@role),
        create({:role, "viewer"}, %{"id" => new}),
        create({:permission, "viewer", {"public", "articles"}, :select}, open)
      ]

      run(steps)
      assert Runner.fetch(Repo, @role) == :absent
      assert stored_role_ids() == [[new]]

      run(steps, :down)
      assert %{"id" => ^old} = Runner.fetch(Repo, @role)
      assert Runner.fetch(Repo, {:role, "viewer"}) == :absent
      assert stored_role_ids() == [[old]]
    end

    test "a role removed and added again with another id by later transitions keeps permissions on the current id" do
      first =
        NativeFixture.system_role(Repo, "reader", [
          %{table: {"public", "articles"}, operation: :select, columns: ["id", "title"]}
        ])

      removal = [drop(@permission), drop(@role)]
      run(removal)
      second = UUID.generate()
      run([create(@role, %{"id" => second}), create(@permission, operation_value(:select))])
      assert stored_role_ids() == [[second]]

      run([drop(@permission), drop(@role)])
      run(removal, :down)
      assert %{"id" => ^first} = Runner.fetch(Repo, @role)
      assert stored_role_ids() == [[first]]
    end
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

  test "a database error names its PostgreSQL condition, never a value" do
    steps = [create(@role, %{"id" => UUID.generate(), "inserted_at" => "secret-marker"})]
    error = assert_raise Error, fn -> run(steps) end

    assert error.message ==
             "native migration refused (invalid_value): :invalid_datetime_format"

    missing = [prefix: "not_installed"]

    error =
      assert_raise Error, fn ->
        Repo.transaction(fn -> Runner.run(Repo, steps, :up, missing) end)
      end

    assert error.message =~ ":undefined_table"
  end

  test "a transaction that is not read committed is refused" do
    error =
      assert_raise Error, fn ->
        Repo.transaction(fn ->
          Repo.query!("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
          Runner.run(Repo, [], :up)
        end)
      end

    assert error.kind == :isolation
    assert error.message =~ "read committed"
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

  describe "check_hasura_equivalence/1" do
    @reader_id "04799932-fb00-401e-83e1-6db8b46391e3"
    @articles {"public", "articles"}

    defp hasura!(extra \\ %{}) do
      MigrationHelpers.clean!(Repo)

      table =
        Map.merge(
          %{
            table: @articles,
            select_permissions: HasuraFixture.select_permissions("reader", ["id", "title"])
          },
          extra
        )

      HasuraFixture.put_metadata!(Repo, HasuraFixture.metadata([table]))
    end

    defp native_steps do
      [
        create(@role, %{"id" => @reader_id}),
        create(@table, %{}),
        create(@permission, %{
          "columns" => ["id", "title"],
          "filter" => %{"v" => 1, "where" => %{"and" => []}}
        })
      ]
    end

    # A migration that applies `steps` and then checks equivalence with `check_opts`.
    defp migration!(steps, check_opts) do
      name = Module.concat(__MODULE__, "Check#{System.unique_integer([:positive])}")

      Code.compile_quoted(
        quote do
          defmodule unquote(name) do
            use Ecto.Migration
            use Authzura.Native.Migration

            def change do
              transition(unquote(Macro.escape(steps)))
              check_hasura_equivalence(unquote(check_opts))
            end
          end
        end
      )

      version = System.unique_integer([:positive, :monotonic])

      on_exit(fn ->
        :code.purge(name)
        :code.delete(name)
        MigrationHelpers.forget_versions!(Repo, version, version + 1)
      end)

      {version, name}
    end

    defp up_refused(migration),
      do: assert_raise(Error, fn -> MigrationHelpers.up(Repo, migration) end)

    test "a transition followed by the check passes when both stores hold the same rules" do
      hasura!()
      assert :ok = MigrationHelpers.up(Repo, migration!(native_steps(), []))
      assert %{"id" => @reader_id} = Runner.fetch(Repo, @role)
    end

    test "the check sees the transition's uncommitted rows" do
      hasura!(%{select_permissions: []})

      assert %Error{kind: :not_equivalent, message: message} =
               up_refused(migration!(native_steps(), []))

      assert message =~ "not_equivalent"
      assert message =~ "reader"
      assert Runner.fetch(Repo, @role) == :absent
    end

    test "the message lists at most 20 lines of Compare.line/1 and the total count" do
      MigrationHelpers.clean!(Repo)
      tables = for n <- 1..25, do: %{table: {"public", "extra_#{n}"}}
      HasuraFixture.put_metadata!(Repo, HasuraFixture.metadata(tables))
      %Error{message: message} = up_refused(migration!([], []))
      assert message =~ "25 differences, showing 20:"
      assert Enum.count(String.split(message, "\n")) == 21
      assert message =~ "table public.extra_"
    end

    test "rollback runs no comparison" do
      hasura!()
      migration = migration!(native_steps(), [])
      assert :ok = MigrationHelpers.up(Repo, migration)
      HasuraFixture.put_metadata!(Repo, HasuraFixture.metadata([%{table: {"public", "users"}}]))
      assert :ok = MigrationHelpers.down(Repo, migration)
      assert Runner.fetch(Repo, @role) == :absent
    end

    test "an accepted warning passes, another warning raises" do
      hasura!(%{
        select_permissions: [
          %{
            role: "reader",
            permission: %{columns: ["id", "title"], filter: %{}, computed_fields: ["label"]}
          }
        ]
      })

      up_refused(migration!(native_steps(), []))
      up_refused(migration!(native_steps(), accept_warnings: [:other]))

      accepted = migration!(native_steps(), accept_warnings: [:computed_fields])
      assert :ok = MigrationHelpers.up(Repo, accepted)
    end

    test "a side that cannot be loaded raises with the bounded kind" do
      hasura!()
      migration = migration!([], prefix: "no_such_schema")
      assert %Error{kind: :not_equivalent, message: message} = up_refused(migration)
      assert message =~ "comparison failed: :native_schema_not_installed"
    end

    test "a refused catalog row raises with its own message" do
      hasura!()
      Repo.query!("UPDATE hdb_catalog.hdb_metadata SET id = 2")
      %Error{message: message} = up_refused(migration!([], []))
      assert message =~ "comparison failed: hdb_metadata holds a row with id 2"
    end

    test "outside a transaction the check refuses at queue time and earlier SQL is not run" do
      hasura!()
      name = Module.concat(__MODULE__, "NoTx#{System.unique_integer([:positive])}")

      Code.compile_quoted(
        quote do
          defmodule unquote(name) do
            use Ecto.Migration
            use Authzura.Native.Migration

            @disable_ddl_transaction true

            def change do
              execute(
                "CREATE TABLE public.check_probe (id bigint)",
                "DROP TABLE public.check_probe"
              )

              check_hasura_equivalence()
            end
          end
        end
      )

      version = System.unique_integer([:positive, :monotonic])

      on_exit(fn ->
        :code.purge(name)
        :code.delete(name)
        Repo.query!("DROP TABLE IF EXISTS public.check_probe")
        MigrationHelpers.forget_versions!(Repo, version, version + 1)
      end)

      assert %Error{kind: :no_transaction} =
               assert_raise(Error, fn -> MigrationHelpers.up(Repo, {version, name}) end)

      assert [[nil]] = Repo.query!("SELECT to_regclass('public.check_probe')").rows

      assert [[0]] =
               Repo.query!("SELECT count(*) FROM schema_migrations WHERE version = $1", [version]).rows
    end

    test "one difference reads in the singular" do
      MigrationHelpers.clean!(Repo)
      HasuraFixture.put_metadata!(Repo, HasuraFixture.metadata([%{table: {"public", "users"}}]))
      %Error{message: message} = up_refused(migration!([], []))
      assert message =~ "1 difference, showing 1:"
    end

    test "an unknown option raises when the migration is built" do
      assert_raise ArgumentError, fn ->
        Authzura.Native.Migration.check_hasura_equivalence(bogus: 1)
      end
    end
  end
end
