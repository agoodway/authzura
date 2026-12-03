defmodule Authzura.MigrationTest.Migrations do
  @moduledoc false
  # Migration modules the tests run with `Ecto.Migrator`.

  alias Authzura.MigrationValues, as: V

  @doc """
  An `execute/2` up function that sends the test process the migration's
  `lock_timeout` and the one the metadata write ran under, as
  `{:lock_timeout, current, write}`. `write` is what the test's
  `authzura_test_write_lock_timeout` trigger recorded, or `nil` when no
  write fired it.
  """
  @spec report_lock_timeout(module()) :: (-> :ok)
  def report_lock_timeout(repo) do
    fn ->
      %{rows: [[timeout, write]]} =
        repo.query!(
          "SELECT current_setting('lock_timeout'), current_setting('authzura_test.write_lock_timeout', true)"
        )

      # The test process started the migration's task.
      [test | _callers] = Process.get(:"$callers")
      send(test, {:lock_timeout, timeout, write})
      :ok
    end
  end

  defmodule ReplaceSource do
    use Ecto.Migration
    use Authzura.Migration

    def change do
      replace_source("default",
        from: V.at({:source, "default"}),
        to: V.source_with_env("OTHER_URL")
      )
    end
  end

  defmodule CreateTable do
    use Ecto.Migration
    use Authzura.Migration

    def change, do: replace_table("public.organizations", from: :absent, to: %{})
  end

  defmodule ReplaceTable do
    use Ecto.Migration
    use Authzura.Migration

    def change do
      replace_table({"public", "articles"},
        from: V.at({:table, "default", {"public", "articles"}}),
        to: %{"configuration" => %{"custom_name" => "posts"}}
      )
    end
  end

  defmodule DropTable do
    use Ecto.Migration
    use Authzura.Migration

    def change do
      replace_table("public.comments",
        from: V.at({:table, "default", {"public", "comments"}}),
        to: :absent
      )
    end
  end

  defmodule CreatePermission do
    use Ecto.Migration
    use Authzura.Migration

    def change do
      replace_permission("public.users", :select, "user",
        from: :absent,
        to: V.select(["id"], %{"id" => %{"_eq" => "X-Hasura-User-Id"}})
      )
    end
  end

  defmodule NarrowSelect do
    use Ecto.Migration
    use Authzura.Migration

    def change do
      replace_permission("public.articles", :select, "user",
        from: V.select(["id", "title"]),
        to: V.select(["id"])
      )
    end
  end

  defmodule WidenSelect do
    use Ecto.Migration
    use Authzura.Migration

    def change do
      replace_permission("public.articles", :select, "user",
        from: V.select(["id"]),
        to: V.select(["id", "title", "body"])
      )
    end
  end

  defmodule DropPermission do
    use Ecto.Migration
    use Authzura.Migration

    def change do
      replace_permission("public.users", :select, "editor",
        from: V.select(["id"]),
        to: :absent
      )
    end
  end

  defmodule CreateRelationship do
    use Ecto.Migration
    use Authzura.Migration

    def change do
      replace_relationship("public.users", :array, "articles",
        from: :absent,
        to: V.users_relationship()
      )
    end
  end

  defmodule DropRelationship do
    use Ecto.Migration
    use Authzura.Migration

    def change do
      replace_relationship("public.articles", :object, "author",
        from: V.at({:relationship, "default", {"public", "articles"}, :object, "author"}),
        to: :absent
      )
    end
  end

  defmodule CreateFunction do
    use Ecto.Migration
    use Authzura.Migration

    def change do
      replace_function("public.recent", from: :absent, to: %{})
      replace_function_permission("public.recent", "user", from: :absent, to: %{}, at: 0)
    end
  end

  defmodule ReplaceFunction do
    use Ecto.Migration
    use Authzura.Migration

    def change do
      replace_function("public.search",
        from: %{},
        to: %{"configuration" => %{"custom_name" => "find"}}
      )
    end
  end

  defmodule InsertFunctionPermission do
    use Ecto.Migration
    use Authzura.Migration

    def change do
      replace_function_permission({"public", "search"}, "c", from: :absent, to: %{}, at: 1)
    end
  end

  defmodule DropFunctionPermission do
    use Ecto.Migration
    use Authzura.Migration

    def change,
      do: replace_function_permission("public.search", "b", from: %{}, to: :absent, at: 0)
  end

  defmodule DropFunctionPermissionWrongAt do
    use Ecto.Migration
    use Authzura.Migration

    def change,
      do: replace_function_permission("public.search", "b", from: %{}, to: :absent, at: 1)
  end

  defmodule RootCommentString do
    use Ecto.Migration
    use Authzura.Migration

    def change do
      replace_table("public.users",
        from: V.rooted_users(%{"name" => "people", "comment" => nil}),
        to: V.rooted_users(%{"name" => "people", "comment" => "Rows"})
      )
    end
  end

  defmodule RootCommentAbsent do
    use Ecto.Migration
    use Authzura.Migration

    def change do
      replace_table("public.users",
        from: V.rooted_users(%{"name" => "people", "comment" => nil}),
        to: V.rooted_users(%{"name" => "people"})
      )
    end
  end

  defmodule MultiStep do
    use Ecto.Migration
    use Authzura.Migration

    def change do
      transition([
        {{:table, "default", "public.organizations"}, from: :absent, to: %{}},
        {{:permission, "default", {"public", "organizations"}, :select, "user"},
         from: :absent, to: V.select(["id", "name"])}
      ])
    end
  end

  defmodule CreateAndGrant do
    use Ecto.Migration
    use Authzura.Migration

    def change do
      create table(:migration_probe, primary_key: false) do
        add(:id, :bigint, primary_key: true)
        add(:label, :text)
      end

      replace_table("public.migration_probe", from: :absent, to: %{})

      replace_permission("public.migration_probe", :select, "user",
        from: :absent,
        to: V.select(["id", "label"])
      )
    end
  end

  defmodule GrantMissingColumn do
    use Ecto.Migration
    use Authzura.Migration

    def change do
      replace_permission("public.users", :select, "user",
        from: :absent,
        to: V.select(["id", "no_such_column"])
      )
    end
  end

  defmodule NoTransaction do
    use Ecto.Migration
    use Authzura.Migration

    @disable_ddl_transaction true

    def change, do: replace_permission("public.users", :select, "user", from: :absent, to: %{})
  end

  defmodule HandEdited do
    use Ecto.Migration
    use Authzura.Migration

    def change do
      replace_permission("public.users", :select, "editor",
        from: V.select(["id"]),
        to: %{
          "permission" => %{
            "filter" => %{},
            "allow_aggregations" => false,
            "columns" => ["id", "email"]
          }
        }
      )
    end
  end

  defmodule OtherSource do
    use Ecto.Migration
    use Authzura.Migration

    def change do
      replace_permission("public.users", :select, "user",
        from: :absent,
        to: V.select(["id"]),
        source: "other"
      )
    end
  end

  defmodule LockTimeout do
    use Ecto.Migration
    use Authzura.Migration

    alias Authzura.MigrationTest.Migrations

    def change do
      execute("SET LOCAL lock_timeout = '4321ms'", "SELECT 1")

      replace_permission("public.users", :select, "user", from: :absent, to: V.select(["id"]))
      execute(Migrations.report_lock_timeout(repo()), fn -> :ok end)
    end
  end

  defmodule DefaultLockTimeout do
    use Ecto.Migration
    use Authzura.Migration

    alias Authzura.MigrationTest.Migrations

    def change do
      replace_permission("public.users", :select, "user", from: :absent, to: V.select(["id"]))
      execute(Migrations.report_lock_timeout(repo()), fn -> :ok end)
    end
  end

  defmodule LockedWrite do
    use Ecto.Migration
    use Authzura.Migration

    def change do
      execute("SET LOCAL lock_timeout = '100ms'", "SELECT 1")
      replace_permission("public.users", :select, "user", from: :absent, to: V.select(["id"]))
    end
  end

  defmodule ComputedField do
    use Ecto.Migration
    use Authzura.Migration

    def change do
      transition([
        {{:table, "default", "public.articles"},
         from: V.at({:table, "default", {"public", "articles"}}),
         to: %{
           "computed_fields" => [
             %{
               "name" => "total",
               "definition" => %{"function" => %{"schema" => "public", "name" => "total"}}
             }
           ]
         }},
        {{:permission, "default", "public.articles", :select, "user"},
         from: V.select(["id", "title"]),
         to: %{
           "permission" => %{"columns" => ["id"], "filter" => %{}, "computed_fields" => ["total"]}
         }}
      ])
    end
  end

  defmodule EmptyValues do
    use Ecto.Migration
    use Authzura.Migration

    def change do
      replace_permission("public.users", :select, "auditor",
        from: V.select([]),
        to: V.select(["id"], %{"id" => %{"_gt" => 0}})
      )

      replace_table("public.users", from: %{}, to: %{"configuration" => %{"comment" => "People"}})
    end
  end
end

defmodule Authzura.MigrationTest do
  use Authzura.CommittedCase

  import ExUnit.CaptureLog

  alias Authzura.{HasuraFixture, Migration, MigrationHelpers}
  alias Authzura.MigrationTest.Migrations, as: M
  alias Authzura.MigrationValues, as: V
  alias Authzura.Sources.Hasura.Transition

  @first_version 20_261_203_000_000

  defp drop_probe, do: Repo.query!("DROP TABLE IF EXISTS public.migration_probe")

  setup do
    drop_probe()
    on_exit(&drop_probe/0)
    MigrationHelpers.put_stored!(Repo, @first_version, @first_version + 1_000)
  end

  @versions %{
    M.ReplaceSource => 20_261_203_000_001,
    M.CreateTable => 20_261_203_000_002,
    M.ReplaceTable => 20_261_203_000_003,
    M.DropTable => 20_261_203_000_004,
    M.CreatePermission => 20_261_203_000_005,
    M.NarrowSelect => 20_261_203_000_006,
    M.WidenSelect => 20_261_203_000_007,
    M.DropPermission => 20_261_203_000_008,
    M.CreateRelationship => 20_261_203_000_009,
    M.DropRelationship => 20_261_203_000_010,
    M.CreateFunction => 20_261_203_000_011,
    M.ReplaceFunction => 20_261_203_000_012,
    M.InsertFunctionPermission => 20_261_203_000_013,
    M.DropFunctionPermission => 20_261_203_000_014,
    M.DropFunctionPermissionWrongAt => 20_261_203_000_015,
    M.RootCommentString => 20_261_203_000_016,
    M.RootCommentAbsent => 20_261_203_000_017,
    M.MultiStep => 20_261_203_000_018,
    M.CreateAndGrant => 20_261_203_000_019,
    M.GrantMissingColumn => 20_261_203_000_020,
    M.NoTransaction => 20_261_203_000_021,
    M.HandEdited => 20_261_203_000_022,
    M.OtherSource => 20_261_203_000_023,
    M.LockTimeout => 20_261_203_000_024,
    M.LockedWrite => 20_261_203_000_025,
    M.ComputedField => 20_261_203_000_026,
    M.EmptyValues => 20_261_203_000_027,
    M.DefaultLockTimeout => 20_261_203_000_028
  }

  defp version(module), do: Map.fetch!(@versions, module)

  defp up(module), do: MigrationHelpers.up(Repo, {version(module), module})
  defp down(module), do: MigrationHelpers.down(Repo, {version(module), module})

  defp stored, do: HasuraFixture.stored!(Repo)

  # A trigger on the metadata row that records the `lock_timeout` a write
  # runs under in the transaction-local setting
  # `authzura_test.write_lock_timeout`. The catalog reset drops the trigger;
  # the function is dropped when the test ends.
  defp record_write_lock_timeout! do
    on_exit(fn ->
      Repo.query!("DROP FUNCTION IF EXISTS public.authzura_test_write_lock_timeout() CASCADE")
    end)

    Repo.query!("""
    CREATE FUNCTION public.authzura_test_write_lock_timeout() RETURNS trigger LANGUAGE plpgsql AS $$
    BEGIN
      PERFORM set_config('authzura_test.write_lock_timeout', current_setting('lock_timeout'), true);
      RETURN NEW;
    END $$
    """)

    Repo.query!("""
    CREATE TRIGGER authzura_test_write_lock_timeout BEFORE INSERT OR UPDATE
    ON hdb_catalog.hdb_metadata FOR EACH ROW
    EXECUTE FUNCTION public.authzura_test_write_lock_timeout()
    """)

    :ok
  end

  defp root_fields(document),
    do:
      Transition.get(document, {:table, "default", {"public", "users"}})["configuration"][
        "custom_root_fields"
      ]

  defp round_trip(module) do
    {before, before_version} = stored()
    assert :ok = up(module)
    {after_up, up_version} = stored()
    assert after_up != before
    assert up_version > before_version
    assert :ok = down(module)
    {after_down, down_version} = stored()
    assert after_down == before
    assert down_version > up_version
    after_up
  end

  defp refused(kind, fun) do
    error = assert_raise Migration.Error, fun
    assert error.kind == kind
    error
  end

  describe "wrappers round trip" do
    test "replace_source" do
      after_up = round_trip(M.ReplaceSource)

      assert %{"from_env" => "OTHER_URL"} =
               get_in(Transition.get(after_up, {:source, "default"}), [
                 "configuration",
                 "connection_info",
                 "database_url"
               ])
    end

    test "replace_table creates, replaces and drops" do
      after_up = round_trip(M.CreateTable)
      assert %{} = Transition.get(after_up, {:table, "default", {"public", "organizations"}})

      round_trip(M.ReplaceTable)
      round_trip(M.DropTable)
    end

    test "replace_permission creates, replaces and drops" do
      after_up = round_trip(M.CreatePermission)

      assert V.select(["id"], %{"id" => %{"_eq" => "X-Hasura-User-Id"}}) ==
               Transition.get(
                 after_up,
                 {:permission, "default", {"public", "users"}, :select, "user"}
               )

      round_trip(M.NarrowSelect)
      after_up = round_trip(M.DropPermission)

      assert :absent ==
               Transition.get(
                 after_up,
                 {:permission, "default", {"public", "users"}, :select, "editor"}
               )
    end

    test "replace_relationship creates and drops" do
      round_trip(M.CreateRelationship)
      round_trip(M.DropRelationship)
    end

    test "replace_function and replace_function_permission" do
      after_up = round_trip(M.CreateFunction)

      assert %{} ==
               Transition.get(
                 after_up,
                 {:function_permission, "default", {"public", "recent"}, "user"}
               )

      round_trip(M.ReplaceFunction)

      after_up = round_trip(M.InsertFunctionPermission)
      [source] = after_up["sources"]
      [function] = source["functions"]
      assert Enum.map(function["permissions"], & &1["role"]) == ["b", "c", "a"]

      round_trip(M.DropFunctionPermission)
    end

    test "dropping a function permission at the wrong index refuses" do
      error = refused(:mismatch, fn -> up(M.DropFunctionPermissionWrongAt) end)
      assert error.message =~ "function permission for role b"
      assert {V.stored(), 1} == stored()
    end

    test "transition applies several steps as one unit" do
      after_up = round_trip(M.MultiStep)

      assert V.select(["id", "name"]) ==
               Transition.get(
                 after_up,
                 {:permission, "default", {"public", "organizations"}, :select, "user"}
               )
    end
  end

  describe "rollback after a later migration changed the same object" do
    test "refuses the earlier rollback alone and restores both in order" do
      {original, 1} = stored()
      assert :ok = up(M.NarrowSelect)
      assert :ok = up(M.WidenSelect)
      {widened, 3} = stored()

      error = refused(:mismatch, fn -> down(M.NarrowSelect) end)
      assert error.message =~ "public.articles"
      assert error.message =~ "select permission for role user"
      assert {^widened, 3} = stored()

      assert :ok = down(M.WidenSelect)
      assert :ok = down(M.NarrowSelect)
      assert {^original, 5} = stored()
    end
  end

  describe "values empty but not absent" do
    test "keep columns: [], filter: {} and a missing comment through up and down" do
      after_up = round_trip(M.EmptyValues)

      assert %{"configuration" => %{"comment" => "People"}} =
               Transition.get(after_up, {:table, "default", {"public", "users"}})

      {document, _version} = stored()

      assert V.select([]) ==
               Transition.get(
                 document,
                 {:permission, "default", {"public", "users"}, :select, "auditor"}
               )

      assert %{} == Transition.get(document, {:table, "default", {"public", "users"}})
    end

    test "a root field comment: nil changed to a string restores the nil on down" do
      HasuraFixture.put_metadata!(Repo, V.rooted_stored(), 1)
      after_up = round_trip(M.RootCommentString)

      assert %{"select" => %{"name" => "people", "comment" => "Rows"}} =
               root_fields(after_up)

      {document, _version} = stored()
      assert document == V.rooted_stored()
      assert %{"select" => %{"name" => "people", "comment" => nil}} = root_fields(document)
    end

    test "a root field comment: nil changed to absent restores the nil on down" do
      HasuraFixture.put_metadata!(Repo, V.rooted_stored(), 1)
      after_up = round_trip(M.RootCommentAbsent)

      # The engine stores a root field without a comment by its name alone.
      assert %{"select" => "people"} = root_fields(after_up)

      {document, _version} = stored()
      assert document == V.rooted_stored()
      assert %{"select" => %{"name" => "people", "comment" => nil}} = root_fields(document)
    end
  end

  describe "validation inside the migration" do
    test "sees a table created earlier in the same change/0" do
      assert :ok = up(M.CreateAndGrant)

      # Each helper is one write.
      assert {document, 3} = stored()

      assert V.select(["id", "label"]) ==
               Transition.get(
                 document,
                 {:permission, "default", {"public", "migration_probe"}, :select, "user"}
               )

      assert :ok = down(M.CreateAndGrant)
      assert {V.stored(), 5} == stored()
    end

    test "a grant on a missing column refuses and writes nothing" do
      error = refused(:denied, fn -> up(M.GrantMissingColumn) end)
      assert error.message =~ "denied"
      assert {V.stored(), 1} == stored()
    end
  end

  describe "a hand-edited to: value" do
    test "up stores the normalized form, and down accepts it" do
      assert :ok = up(M.HandEdited)
      {document, 2} = stored()

      assert V.select(["id", "email"]) ==
               Transition.get(
                 document,
                 {:permission, "default", {"public", "users"}, :select, "editor"}
               )

      assert :ok = down(M.HandEdited)
      assert {V.stored(), 3} == stored()
    end
  end

  describe "refusals" do
    test "@disable_ddl_transaction refuses before reading the row" do
      # A catalog without hdb_metadata fails any read of the row.
      Repo.query!("DROP TABLE hdb_catalog.hdb_metadata")
      refused(:no_transaction, fn -> up(M.NoTransaction) end)
    end

    test "a step addressing another source refuses" do
      error = refused(:unvalidated_source, fn -> up(M.OtherSource) end)
      assert error.message =~ "other"
      assert {V.stored(), 1} == stored()
    end

    test "another source holding tables refuses" do
      other = HasuraFixture.metadata([%{table: {"public", "users"}}], source: "other")
      document = Map.update!(V.stored(), "sources", &(&1 ++ other["sources"]))
      HasuraFixture.put_metadata!(Repo, document, 1)

      refused(:unvalidated_sources, fn -> up(M.CreatePermission) end)
      assert {^document, 1} = stored()
    end

    test "no metadata row refuses with :missing_parent" do
      HasuraFixture.reset_catalog!(Repo)
      refused(:missing_parent, fn -> up(M.CreatePermission) end)
      assert [] == HasuraFixture.rows!(Repo, "SELECT 1 FROM hdb_catalog.hdb_metadata")
    end

    test "replace_source refuses :absent on either side" do
      assert_raise ArgumentError, fn ->
        Migration.replace_source("default", from: :absent, to: %{})
      end

      assert_raise ArgumentError, fn ->
        Migration.replace_source("default", from: %{}, to: :absent)
      end
    end

    test "a name with more than one dot raises ArgumentError" do
      assert_raise ArgumentError, ~r/a\.b\.c/, fn ->
        Migration.replace_table("a.b.c", from: :absent, to: %{})
      end

      assert_raise ArgumentError, fn ->
        Migration.transition([{{:table, "default", "a.b.c"}, from: :absent, to: %{}}])
      end
    end
  end

  describe "engine quirks outside the addressed values" do
    test "connection_lifetime: 0 and empty column_config stay untouched" do
      document =
        V.stored()
        |> update_in(["sources", Access.at(0), "configuration", "connection_info"], fn info ->
          Map.put(info, "pool_settings", %{"connection_lifetime" => 0})
        end)
        |> update_in(["sources", Access.at(0), "tables", Access.at(0)], fn table ->
          Map.put(table, "configuration", %{
            "column_config" => %{"id" => %{}},
            "custom_column_names" => %{},
            "custom_root_fields" => %{}
          })
        end)

      HasuraFixture.put_metadata!(Repo, document, 1)

      assert :ok = up(M.CreatePermission)
      {after_up, 2} = stored()

      for address <- [{:source, "default"}, {:table, "default", {"public", "articles"}}] do
        assert Transition.get(after_up, address) == Transition.get(document, address)
      end

      assert :ok = down(M.CreatePermission)
      assert {^document, 3} = stored()
    end
  end

  describe "lock_timeout" do
    setup do
      record_write_lock_timeout!()
    end

    test "a helper writes under the migration's own lock_timeout and leaves it" do
      assert :ok = up(M.LockTimeout)
      assert_received {:lock_timeout, "4321ms", "4321ms"}
    end

    test "a migration that sets none writes under the 5s default, then leaves none set" do
      assert :ok = up(M.DefaultLockTimeout)
      assert_received {:lock_timeout, "0", "5s"}
    end

    test "a write that times out on the row lock raises and writes nothing" do
      parent = self()

      holder =
        spawn_link(fn ->
          Repo.transaction(fn ->
            Repo.query!("SELECT 1 FROM hdb_catalog.hdb_metadata WHERE id = 1 FOR UPDATE")
            send(parent, :locked)
            receive do: (:release -> :ok)
          end)

          send(parent, :released)
        end)

      assert_receive :locked
      error = refused(:catalog, fn -> up(M.LockedWrite) end)
      assert error.message =~ "locked"
      send(holder, :release)
      assert_receive :released
      assert {V.stored(), 1} == stored()
    end
  end

  describe "diagnostics" do
    test "warnings are logged and do not refuse" do
      output = capture_log(fn -> assert :ok = up(M.ComputedField) end)
      assert output =~ "warning user public.articles select"
      assert output =~ "0 denied, 1 warnings"
      assert {_document, 2} = stored()
    end
  end
end
