defmodule Authzura.Sources.Hasura.CatalogTest.ExtensionRepo do
  @moduledoc false
  # `Repo` as a server without a built-in `gen_random_uuid()`, on which the
  # bootstrap creates the pgcrypto extension.

  alias Authzura.Test.Repo

  defdelegate transaction(fun), to: Repo
  defdelegate rollback(value), to: Repo
  defdelegate query(sql, params, opts), to: Repo

  def query!("SELECT to_regprocedure('pg_catalog.gen_random_uuid()')" <> _, _params, _opts),
    do: %{rows: [[false]]}

  def query!(sql, params, opts), do: Repo.query!(sql, params, opts)
end

defmodule Authzura.Sources.Hasura.CatalogTest do
  use Authzura.DataCase, async: false

  alias Authzura.HasuraFixture
  alias Authzura.Sources.Hasura.Catalog
  alias Authzura.Sources.Hasura.Catalog.{Baseline, Error}
  alias Authzura.Sources.Hasura.CatalogTest.ExtensionRepo

  @doc_a HasuraFixture.metadata([])
  @doc_b HasuraFixture.metadata([], source: "other")

  defp sql!(sql, params \\ []), do: HasuraFixture.rows!(Repo, sql, params)
  defp drop_catalog!, do: HasuraFixture.drop_catalog!(Repo)
  defp empty_catalog!, do: HasuraFixture.empty_catalog!(Repo)
  defp seed_row!(document, version \\ 1), do: HasuraFixture.put_metadata!(Repo, document, version)

  defp stored do
    [[document, version]] =
      sql!("SELECT metadata::jsonb, resource_version FROM hdb_catalog.hdb_metadata WHERE id = 1")

    {document, version}
  end

  test "fresh database: creates the full catalog at the writer's version, resource_version 1" do
    drop_catalog!()

    assert {:ok, %Baseline{state: :no_schema, document: nil, resource_version: :absent} = base} =
             Catalog.baseline(Repo)

    assert {:ok, :applied, 1} = Catalog.write(Repo, @doc_a, base, sources: ["default"])

    version = Catalog.version()

    assert [[^version, true, true]] =
             sql!(
               "SELECT version, upgraded_on IS NOT NULL, hasura_uuid IS NOT NULL FROM hdb_catalog.hdb_version"
             )

    assert {@doc_a, 1} = stored()
    assert [[1]] = sql!("SELECT count(*)::int FROM hdb_catalog.hdb_metadata")
  end

  test "stand-in catalog with only hdb_metadata is accepted" do
    assert {:ok, %Baseline{state: :ready, document: nil, resource_version: :absent} = base} =
             Catalog.baseline(Repo)

    assert {:ok, :applied, 1} = Catalog.write(Repo, @doc_a, base)
    assert {@doc_a, 1} = stored()
  end

  test "a schema that holds nothing is :empty_schema" do
    sql!("DROP TABLE hdb_catalog.hdb_metadata")

    assert {:ok,
            %Baseline{
              state: :empty_schema,
              document: nil,
              resource_version: :absent,
              catalog_versions: nil
            } = base} = Catalog.baseline(Repo)

    assert {:ok, :would_apply, 1} = Catalog.write(Repo, @doc_a, base, dry_run: true)
    assert [] = HasuraFixture.catalog_objects!(Repo)
  end

  test "existing schema with host objects: creates the catalog beside them" do
    empty_catalog!()
    sql!("CREATE TABLE hdb_catalog.host_note (id integer PRIMARY KEY, body text)")
    sql!("INSERT INTO hdb_catalog.host_note VALUES (1, 'kept')")

    assert {:ok, %Baseline{state: :empty_schema} = base} = Catalog.baseline(Repo)
    assert {:ok, :applied, 1} = Catalog.write(Repo, @doc_a, base)

    version = Catalog.version()
    assert [[^version]] = sql!("SELECT version FROM hdb_catalog.hdb_version")
    assert {@doc_a, 1} = stored()
    assert [[1, "kept"]] = sql!("SELECT id, body FROM hdb_catalog.host_note")
  end

  test "objects/0 lists every object the bootstrap creates" do
    empty_catalog!()
    {:ok, base} = Catalog.baseline(Repo)
    assert {:ok, :applied, 1} = Catalog.write(Repo, @doc_a, base)

    created =
      Enum.group_by(HasuraFixture.catalog_objects!(Repo), &hd/1, fn [_kind, name, _body] ->
        name
      end)

    %{tables: tables, indexes: indexes, functions: functions} = Catalog.objects()
    assert created == %{"relation" => Enum.sort(tables ++ indexes), "function" => functions}
  end

  for {object, statements} <- [
        {"hdb_version without hdb_metadata",
         ["CREATE TABLE hdb_catalog.hdb_version (version text NOT NULL)"]},
        {"a host view named hdb_metadata",
         ["CREATE VIEW hdb_catalog.hdb_metadata AS SELECT 1 AS id"]},
        {"a host view named as a catalog table",
         ["CREATE VIEW hdb_catalog.hdb_action_log AS SELECT 1 AS id"]},
        {"a host type named as a catalog table",
         ["CREATE TYPE hdb_catalog.hdb_action_log AS ENUM ('a')"]},
        {"a host index named as a catalog index",
         [
           "CREATE TABLE hdb_catalog.host_note (id integer)",
           "CREATE INDEX hdb_cron_event_status ON hdb_catalog.host_note (id)"
         ]},
        {"a host gen_hasura_uuid()", [HasuraFixture.host_function()]},
        {"a host gen_hasura_uuid(int)", [HasuraFixture.host_function("int")]}
      ] do
    test "#{object} is :partial_catalog, before and after the baseline" do
      empty_catalog!()
      {:ok, empty} = Catalog.baseline(Repo)
      Enum.each(unquote(statements), &sql!/1)
      before = HasuraFixture.catalog_objects!(Repo)

      assert {:error, %Error{kind: :partial_catalog}} = Catalog.baseline(Repo)
      assert {:error, %Error{kind: :partial_catalog}} = Catalog.write(Repo, @doc_a, empty)
      assert before == HasuraFixture.catalog_objects!(Repo)
    end
  end

  test "a partitioned hdb_metadata counts as the table" do
    empty_catalog!()

    sql!(
      "CREATE TABLE hdb_catalog.hdb_metadata (id integer, metadata json, resource_version integer) PARTITION BY RANGE (id)"
    )

    assert {:ok, %Baseline{state: :ready, document: nil}} = Catalog.baseline(Repo)
  end

  test "hdb_version 47 is :foreign_catalog_version" do
    sql!("CREATE TABLE hdb_catalog.hdb_version (version text NOT NULL)")
    sql!("INSERT INTO hdb_catalog.hdb_version VALUES ('47')")
    version = Catalog.version()

    assert {:error, %Error{kind: :foreign_catalog_version, expected: ^version, actual: "47"}} =
             Catalog.baseline(Repo)
  end

  test "a catalog of another engine generation, with no hdb_metadata, is :foreign_catalog_version" do
    empty_catalog!()
    sql!("CREATE TABLE hdb_catalog.hdb_version (version text NOT NULL)")
    sql!("INSERT INTO hdb_catalog.hdb_version VALUES ('40')")
    version = Catalog.version()

    assert {:error, %Error{kind: :foreign_catalog_version, expected: ^version, actual: "40"}} =
             Catalog.baseline(Repo)
  end

  for {what, statements} <- [
        {"a table with no version column", ["CREATE TABLE hdb_catalog.hdb_version (id integer)"]},
        {"an index",
         [
           "CREATE TABLE hdb_catalog.unrelated (id integer)",
           "CREATE INDEX hdb_version ON hdb_catalog.unrelated (id)"
         ]},
        {"a view over another table",
         [
           "CREATE TABLE hdb_catalog.unrelated (id integer)",
           "CREATE VIEW hdb_catalog.hdb_version AS SELECT id FROM hdb_catalog.unrelated"
         ]}
      ] do
    test "hdb_version as #{what} is :partial_catalog" do
      for statement <- unquote(statements), do: sql!(statement)

      assert {:error, %Error{kind: :partial_catalog}} = Catalog.baseline(Repo)
    end
  end

  test "an empty hdb_version is :foreign_catalog_version" do
    sql!("CREATE TABLE hdb_catalog.hdb_version (version text NOT NULL)")

    assert {:error, %Error{kind: :foreign_catalog_version, actual: "none"} = error} =
             Catalog.baseline(Repo)

    assert Exception.message(error) =~ "found none"
  end

  test "hdb_version changed after the baseline is :foreign_catalog_version" do
    sql!("CREATE TABLE hdb_catalog.hdb_version (version text NOT NULL)")
    sql!("INSERT INTO hdb_catalog.hdb_version VALUES ($1)", [Catalog.version()])
    {:ok, base} = Catalog.baseline(Repo)
    sql!("UPDATE hdb_catalog.hdb_version SET version = '49'")

    assert {:error, %Error{kind: :foreign_catalog_version, actual: "49"}} =
             Catalog.write(Repo, @doc_a, base)

    assert [] = sql!("SELECT 1 FROM hdb_catalog.hdb_metadata")
  end

  test "a sole row whose id is not 1 is :unexpected_row_id" do
    sql!(
      "INSERT INTO hdb_catalog.hdb_metadata (id, metadata, resource_version) VALUES (2, '{}', 3)"
    )

    assert {:error, %Error{kind: :unexpected_row_id, expected: 1, actual: 2}} =
             Catalog.baseline(Repo)
  end

  test "a role that cannot create the catalog is :bootstrap_privilege" do
    drop_catalog!()
    {:ok, base} = Catalog.baseline(Repo)
    sql!("CREATE ROLE authzura_no_create NOLOGIN")
    sql!("SET ROLE authzura_no_create")

    assert {:error, %Error{kind: :bootstrap_privilege}} = Catalog.write(Repo, @doc_a, base)
    sql!("RESET ROLE")
  end

  test "a role that cannot create in the existing schema is :bootstrap_privilege" do
    empty_catalog!()
    {:ok, base} = Catalog.baseline(Repo)
    sql!("CREATE ROLE authzura_no_create NOLOGIN")
    sql!("GRANT USAGE ON SCHEMA hdb_catalog TO authzura_no_create")
    sql!("SET ROLE authzura_no_create")

    assert {:error, %Error{kind: :bootstrap_privilege}} = Catalog.write(Repo, @doc_a, base)
    sql!("RESET ROLE")
    assert [] = HasuraFixture.catalog_objects!(Repo)
  end

  test "a role granted USAGE and CREATE on the existing schema creates the catalog" do
    empty_catalog!()
    {:ok, base} = Catalog.baseline(Repo)
    sql!("CREATE ROLE authzura_schema_only NOLOGIN")
    sql!("GRANT USAGE, CREATE ON SCHEMA hdb_catalog TO authzura_schema_only")
    sql!("SET ROLE authzura_schema_only")

    assert {:ok, :applied, 1} = Catalog.write(Repo, @doc_a, base)
    sql!("RESET ROLE")
    assert {@doc_a, 1} = stored()
  end

  test "a duplicate object the pgcrypto extension meets is raised as it is" do
    sql!("DROP EXTENSION IF EXISTS pgcrypto")
    sql!("CREATE FUNCTION public.gen_salt(text) RETURNS text LANGUAGE sql AS 'SELECT $1'")
    empty_catalog!()
    {:ok, base} = Catalog.baseline(Repo)

    error = assert_raise Postgrex.Error, fn -> Catalog.write(ExtensionRepo, @doc_a, base) end
    assert %{postgres: %{code: :duplicate_function, message: message}} = error
    assert message =~ "gen_salt"
  end

  test "two rows is :multiple_rows" do
    seed_row!(@doc_a)

    sql!(
      "INSERT INTO hdb_catalog.hdb_metadata (id, metadata, resource_version) VALUES (2, '{}', 2)"
    )

    assert {:error, %Error{kind: :multiple_rows, actual: 2}} = Catalog.baseline(Repo)
  end

  test "same document is :unchanged and keeps resource_version" do
    seed_row!(@doc_a, 5)
    {:ok, base} = Catalog.baseline(Repo)

    assert {:ok, :unchanged, 5} = Catalog.write(Repo, @doc_a, base)
    assert {@doc_a, 5} = stored()
  end

  test "changed document bumps resource_version by 1" do
    seed_row!(@doc_a, 5)
    {:ok, base} = Catalog.baseline(Repo)

    assert {:ok, :applied, 6} = Catalog.write(Repo, @doc_b, base)
    assert {@doc_b, 6} = stored()
  end

  test "notification row carries the new version and sources" do
    drop_catalog!()
    {:ok, base} = Catalog.baseline(Repo)
    assert {:ok, :applied, 1} = Catalog.write(Repo, @doc_a, base, sources: ["default"])
    {:ok, base} = Catalog.baseline(Repo)
    assert {:ok, :applied, 2} = Catalog.write(Repo, @doc_b, base, sources: ["default"])

    assert [[notification, 2, instance_id]] =
             sql!(
               "SELECT notification::jsonb, resource_version, instance_id::text FROM hdb_catalog.hdb_schema_notifications WHERE id = 1"
             )

    assert notification == %{
             "metadata" => false,
             "remote_schemas" => [],
             "sources" => ["default"],
             "data_connectors" => []
           }

    assert {:ok, _} = Ecto.UUID.cast(instance_id)
  end

  test "the notification's sources default to the document's source names" do
    drop_catalog!()
    {:ok, base} = Catalog.baseline(Repo)
    assert {:ok, :applied, 1} = Catalog.write(Repo, @doc_b, base)

    assert [[%{"sources" => ["other"]}]] =
             sql!(
               "SELECT notification::jsonb FROM hdb_catalog.hdb_schema_notifications WHERE id = 1"
             )
  end

  test "no notification table: write still succeeds" do
    {:ok, base} = Catalog.baseline(Repo)

    assert [[false]] =
             sql!("SELECT to_regclass('hdb_catalog.hdb_schema_notifications') IS NOT NULL")

    assert {:ok, :applied, 1} = Catalog.write(Repo, @doc_a, base, sources: ["default"])
  end

  test "dry_run compares with the stored row and never writes" do
    seed_row!(@doc_a, 3)
    {:ok, base} = Catalog.baseline(Repo)

    assert {:ok, :would_apply, 4} = Catalog.write(Repo, @doc_b, base, dry_run: true)
    assert {:ok, :unchanged, 3} = Catalog.write(Repo, @doc_a, base, dry_run: true)
    assert {@doc_a, 3} = stored()

    drop_catalog!()
    {:ok, fresh} = Catalog.baseline(Repo)
    assert {:ok, :would_apply, 1} = Catalog.write(Repo, @doc_a, fresh, dry_run: true)
    assert {:ok, %Baseline{state: :no_schema}} = Catalog.baseline(Repo)
  end
end

defmodule Authzura.Sources.Hasura.CatalogConflictTest.RacingRepo do
  @moduledoc false
  # `Repo`, with another session running the statement given to `race/1` just
  # before the bootstrap (the only caller of `query/3`) runs the script that
  # creates the catalog, after its checks have passed.

  alias Authzura.Test.Repo

  defdelegate transaction(fun), to: Repo
  defdelegate rollback(value), to: Repo
  defdelegate query!(sql, params, opts), to: Repo
  defdelegate all(query, opts), to: Repo

  def race(statement), do: Process.put(__MODULE__, statement)

  def query(sql, params, opts) do
    if sql =~ "CREATE TABLE hdb_catalog.hdb_version" do
      statement = Process.get(__MODULE__)
      Task.await(Task.async(fn -> Repo.query!(statement) end))
    end

    Repo.query(sql, params, opts)
  end
end

defmodule Authzura.Sources.Hasura.CatalogConflictTest.RewritingRepo do
  @moduledoc false
  # `Repo` whose first read of the metadata row is followed by a write of
  # another document, as a concurrent writer would make between two queries.

  alias Authzura.HasuraFixture
  alias Authzura.Test.Repo

  defdelegate transaction(fun), to: Repo
  defdelegate rollback(value), to: Repo
  defdelegate query(sql, params, opts), to: Repo
  defdelegate query!(sql, params, opts), to: Repo
  defdelegate one(query, opts), to: Repo

  def all(query, opts) do
    rows = Repo.all(query, opts)

    if Enum.any?(rows, &match?([1, _text, _version, _digest], &1)) and
         Process.get(:rewritten) != true do
      Process.put(:rewritten, true)
      HasuraFixture.put_metadata!(Repo, HasuraFixture.metadata([], source: "other"), 2)
    end

    rows
  end
end

defmodule Authzura.Sources.Hasura.CatalogConflictTest do
  use Authzura.CommittedCase

  alias Authzura.{CommittedCase, HasuraFixture}
  alias Authzura.Model.Snapshot
  alias Authzura.Sources.Hasura
  alias Authzura.Sources.Hasura.Catalog
  alias Authzura.Sources.Hasura.Catalog.Error
  alias Authzura.Sources.Hasura.CatalogConflictTest.{RacingRepo, RewritingRepo}
  alias Authzura.Test.ReadOnlyRepo

  @doc_a HasuraFixture.metadata([])
  @doc_b HasuraFixture.metadata([], source: "other")
  @doc_other HasuraFixture.metadata([], source: "third")
  @stored_sql "SELECT metadata::jsonb, resource_version FROM hdb_catalog.hdb_metadata"

  setup do
    HasuraFixture.isolate_catalog!(Repo)
  end

  # Bootstraps an empty schema while another session runs `statement` after
  # the checks, and returns what the schema then holds.
  defp lose_race!(statement) do
    HasuraFixture.empty_catalog!(Repo)
    {:ok, base} = Catalog.baseline(Repo)
    RacingRepo.race(statement)

    assert {:error, %Error{kind: :concurrent_bootstrap}} =
             Catalog.write(RacingRepo, @doc_a, base)

    assert {:error, %Error{kind: :partial_catalog}} = Catalog.baseline(Repo)
    HasuraFixture.catalog_objects!(Repo)
  end

  test "absent baseline but a row appears before write is :version_conflict" do
    {:ok, base} = Catalog.baseline(Repo)
    HasuraFixture.put_metadata!(Repo, @doc_other, 1)

    assert {:error, %Error{kind: :version_conflict, expected: :absent, actual: 1}} =
             Catalog.write(Repo, @doc_a, base)

    assert [[@doc_other]] =
             Repo.query!("SELECT metadata::jsonb FROM hdb_catalog.hdb_metadata").rows
  end

  test "a second row appearing before write is :multiple_rows" do
    HasuraFixture.put_metadata!(Repo, @doc_a, 1)
    {:ok, base} = Catalog.baseline(Repo)

    HasuraFixture.rows!(
      Repo,
      "INSERT INTO hdb_catalog.hdb_metadata (id, metadata, resource_version) VALUES (2, '{}', 1)"
    )

    assert {:error, %Error{kind: :multiple_rows, actual: 2}} = Catalog.write(Repo, @doc_b, base)
  end

  test "a catalog created by another writer after the baseline is :concurrent_bootstrap" do
    HasuraFixture.drop_catalog!(Repo)
    {:ok, base} = Catalog.baseline(Repo)
    HasuraFixture.reset_catalog!(Repo)

    assert {:error, %Error{kind: :concurrent_bootstrap} = error} =
             Catalog.write(Repo, @doc_a, base)

    assert Exception.message(error) ==
             "another writer created hdb_catalog, or an object in it, at the same time; run again"

    assert [] = HasuraFixture.rows!(Repo, "SELECT 1 FROM hdb_catalog.hdb_metadata")
  end

  test "a catalog created in an existing schema after the baseline is :concurrent_bootstrap" do
    HasuraFixture.empty_catalog!(Repo)
    {:ok, base} = Catalog.baseline(Repo)
    assert {:ok, :applied, 1} = Catalog.write(Repo, @doc_other, base)

    assert {:error, %Error{kind: :concurrent_bootstrap}} = Catalog.write(Repo, @doc_a, base)
    assert {@doc_other, 1} = HasuraFixture.stored!(Repo)
  end

  test "a host function created after the collision check is never replaced" do
    assert [["function", "gen_hasura_uuid", "SELECT NULL::uuid"]] =
             lose_race!(HasuraFixture.host_function())
  end

  test "a host type created under a table's name after the check is :concurrent_bootstrap" do
    assert [["type", "hdb_action_log", nil]] =
             lose_race!("CREATE TYPE hdb_catalog.hdb_action_log AS ENUM ('a')")
  end

  test "a bootstrap that waits for another one in the same schema is :concurrent_bootstrap" do
    HasuraFixture.empty_catalog!(Repo)
    {:ok, base} = Catalog.baseline(Repo)

    {:ok, waiting} =
      Repo.transaction(fn ->
        assert {:ok, :applied, 1} = Catalog.write(Repo, @doc_other, base)
        waiting = Task.async(fn -> Catalog.write(Repo, @doc_a, base) end)
        assert CommittedCase.blocking?(Repo)
        waiting
      end)

    assert {:error, %Error{kind: :concurrent_bootstrap}} = Task.await(waiting)
    assert {@doc_other, 1} = HasuraFixture.stored!(Repo)
  end

  test "concurrent bump fails with :version_conflict naming both versions" do
    HasuraFixture.put_metadata!(Repo, @doc_a, 1)
    {:ok, base} = Catalog.baseline(Repo)

    Task.await(
      Task.async(fn ->
        Repo.query!(
          "UPDATE hdb_catalog.hdb_metadata SET metadata = $1::json, resource_version = 2",
          [@doc_other]
        )
      end)
    )

    assert {:error, %Error{kind: :version_conflict, expected: 1, actual: 2} = error} =
             Catalog.write(Repo, @doc_b, base)

    assert Exception.message(error) ==
             "hdb_metadata changed since it was read (expected resource_version 1, found 2)"

    assert [[@doc_other, 2]] =
             Repo.query!("SELECT metadata::jsonb, resource_version FROM hdb_catalog.hdb_metadata").rows
  end

  test "a rewrite that keeps the version is :content_conflict, not a version conflict" do
    HasuraFixture.put_metadata!(Repo, @doc_a, 1)
    {:ok, base} = Catalog.baseline(Repo)

    Task.await(
      Task.async(fn ->
        Repo.query!("UPDATE hdb_catalog.hdb_metadata SET metadata = $1::json", [@doc_other])
      end)
    )

    assert {:error, %Error{kind: :content_conflict} = error} = Catalog.write(Repo, @doc_b, base)
    refute Exception.message(error) =~ "expected resource_version"
    assert [[@doc_other, 1]] = HasuraFixture.rows!(Repo, @stored_sql)
  end

  test "a rewrite of the same text at the same version is not a conflict" do
    HasuraFixture.put_metadata!(Repo, @doc_a, 1)
    {:ok, base} = Catalog.baseline(Repo)
    Repo.query!("UPDATE hdb_catalog.hdb_metadata SET metadata = metadata")

    assert {:ok, :applied, 2} = Catalog.write(Repo, @doc_b, base)
  end

  test "a write the table turns into no change is :not_written" do
    HasuraFixture.put_metadata!(Repo, @doc_a, 1)
    {:ok, base} = Catalog.baseline(Repo)

    Repo.query!("""
    CREATE FUNCTION public.authzura_test_keep_old() RETURNS trigger LANGUAGE plpgsql AS $$
    BEGIN RETURN OLD; END $$
    """)

    on_exit(fn ->
      Repo.query!("DROP FUNCTION IF EXISTS public.authzura_test_keep_old() CASCADE")
    end)

    Repo.query!("""
    CREATE TRIGGER authzura_test_keep_old BEFORE UPDATE ON hdb_catalog.hdb_metadata
    FOR EACH ROW EXECUTE FUNCTION public.authzura_test_keep_old()
    """)

    assert {:error, %Error{kind: :not_written, expected: 1, actual: 1}} =
             Catalog.write(Repo, @doc_b, base)

    assert [[@doc_a, 1]] = HasuraFixture.rows!(Repo, @stored_sql)
  end

  describe "a stored row that does not read back exactly" do
    defp put_text!(text),
      do: Repo.query!("UPDATE hdb_catalog.hdb_metadata SET metadata = $1::text::json", [text])

    setup do
      HasuraFixture.put_metadata!(Repo, @doc_a, 1)
      :ok
    end

    test "a repeated key is :repeated_key, naming its place and nothing else" do
      put_text!(~s({"version": 3, "sources": [{"name": "a", "name": "marker_value"}]}))

      assert {:error, %Error{kind: :repeated_key, actual: "sources.0"} = error} =
               Catalog.baseline(Repo)

      refute Exception.message(error) =~ "marker_value"
    end

    test "a repeated key at the top is refused" do
      put_text!(~s({"version": 3, "version": 3, "sources": []}))

      assert {:error, %Error{kind: :repeated_key, actual: "the document"}} =
               Catalog.baseline(Repo)
    end

    test "\\u0000 is :null_character, not a database error" do
      put_text!(~s({"version": 3, "sources": [{"name": "a\\u0000marker_value"}]}))

      assert {:error, %Error{kind: :null_character, actual: "sources.0.name"} = error} =
               Catalog.baseline(Repo)

      refute Exception.message(error) =~ "marker_value"
    end

    test "a decimal past float precision is :inexact_document" do
      put_text!(~s({"version": 3, "sources": [], "x": 1.00000000000000001}))
      assert {:error, %Error{kind: :inexact_document}} = Catalog.baseline(Repo)
    end

    test "a write that lands after the row was read is not reported as a damaged row" do
      assert {:ok, %Catalog.Baseline{document: @doc_a, resource_version: 1}} =
               Catalog.baseline(RewritingRepo)

      assert {@doc_b, 2} = HasuraFixture.stored!(Repo)
    end

    test "other numbers and escapes read back exactly" do
      put_text!(
        ~s({"version": 3, "sources": [], "x": [1e2, 0.5, 12345678901234567890, "\\u00e9"]})
      )

      assert {:ok, %Catalog.Baseline{digest: digest}} = Catalog.baseline(Repo)
      assert is_binary(digest)
    end
  end

  test "a row lock held past the lock timeout is :locked" do
    HasuraFixture.put_metadata!(Repo, @doc_a, 1)
    {:ok, base} = Catalog.baseline(Repo)
    parent = self()

    holder =
      Task.async(fn ->
        Repo.transaction(fn ->
          Repo.query!("SELECT 1 FROM hdb_catalog.hdb_metadata FOR UPDATE")
          send(parent, :locked)

          receive do
            :release -> :ok
          end
        end)
      end)

    assert_receive :locked, 5_000

    assert {:error, %Error{kind: :locked}} =
             Catalog.write(Repo, @doc_b, base, lock_timeout: "100ms")

    send(holder.pid, :release)
    Task.await(holder)

    assert [[@doc_a, 1]] =
             HasuraFixture.rows!(
               Repo,
               "SELECT metadata::jsonb, resource_version FROM hdb_catalog.hdb_metadata"
             )
  end

  test "an enclosing transaction keeps its own lock_timeout after the write" do
    HasuraFixture.put_metadata!(Repo, @doc_a, 1)
    {:ok, base} = Catalog.baseline(Repo)

    Repo.transaction(fn ->
      Repo.query!("SET LOCAL lock_timeout = '1234ms'")
      assert {:ok, :applied, 2} = Catalog.write(Repo, @doc_b, base, lock_timeout: "100ms")
      assert %{rows: [["1234ms"]]} = Repo.query!("SHOW lock_timeout")
    end)
  end

  test "stores the bytes Authzura hashes, whatever JSON library the connection uses" do
    # Over 32 keys, so `Jason` and `JSON` order the map's keys differently.
    configuration =
      Map.new(1..40, &{"key_#{&1}", &1})
      |> Map.put("connection_info", %{"database_url" => %{"from_env" => "PG_URL"}})

    document = put_in(@doc_a, ["sources", Access.at(0), "configuration"], configuration)
    assert Jason.encode!(configuration) != JSON.encode!(configuration)

    {:ok, pid} =
      Repo.start_link(
        name: nil,
        types: Authzura.Test.JSONTypes,
        pool: DBConnection.ConnectionPool,
        pool_size: 1
      )

    previous = Repo.put_dynamic_repo(pid)

    try do
      Repo.transaction(fn ->
        {:ok, base} = Catalog.baseline(Repo)
        assert {:ok, :applied, 1} = Catalog.write(Repo, document, base)

        assert {:ok, %Snapshot{version: {:candidate, digest}}} =
                 Hasura.check_document(document, data_repo: Repo, transaction: :current)

        assert [[^digest]] =
                 HasuraFixture.rows!(
                   Repo,
                   "SELECT md5(metadata::text) FROM hdb_catalog.hdb_metadata"
                 )

        Repo.rollback(:checked)
      end)
    after
      Repo.put_dynamic_repo(previous)
      Supervisor.stop(pid)
    end
  end

  test "a bootstrap failure other than a conflict raises" do
    HasuraFixture.drop_catalog!(Repo)
    {:ok, base} = Catalog.baseline(Repo)
    start_supervised!({ReadOnlyRepo, ReadOnlyRepo.start_options()})

    error = assert_raise Postgrex.Error, fn -> Catalog.write(ReadOnlyRepo, @doc_a, base) end
    assert %Postgrex.Error{postgres: %{code: :read_only_sql_transaction}} = error
    assert [[nil]] = HasuraFixture.rows!(Repo, "SELECT to_regnamespace('hdb_catalog')::text")
  end
end

defmodule Authzura.Sources.Hasura.CatalogErrorTest do
  use ExUnit.Case, async: true

  alias Authzura.Sources.Hasura.Catalog.Error

  @messages [
    {%Error{kind: :partial_catalog},
     "hdb_catalog has no hdb_metadata table but holds other objects with the catalog's names; " <>
       "restore the table if it was dropped; drop or rename only objects that are your own, " <>
       "never Hasura's"},
    {%Error{kind: :foreign_catalog_version, expected: "48", actual: "47"},
     "hdb_catalog belongs to another engine version (expected 48, found 47)"},
    {%Error{kind: :multiple_rows, expected: 1, actual: 2},
     "hdb_metadata holds 2 rows, expected at most one"},
    {%Error{kind: :unexpected_row_id, expected: 1, actual: 2},
     "hdb_metadata holds a row with id 2, expected id 1"},
    {%Error{kind: :version_conflict, expected: :absent, actual: 1},
     "hdb_metadata changed since it was read (expected resource_version :absent, found 1)"},
    {%Error{kind: :concurrent_bootstrap},
     "another writer created hdb_catalog, or an object in it, at the same time; run again"},
    {%Error{kind: :bootstrap_privilege},
     "the metadata repo's role cannot create the hdb_catalog schema, the objects in it or the " <>
       "pgcrypto extension; run once with a role that can, or have the database owner create an " <>
       "empty hdb_catalog schema (and pgcrypto before PostgreSQL 13) and grant the role USAGE " <>
       "and CREATE on the schema"},
    {%Error{kind: :locked}, "the metadata row is locked by another writer; run again"},
    {%Error{kind: :content_conflict},
     "hdb_metadata changed since it was read (same resource_version, other content)"},
    {%Error{kind: :not_written, expected: 1, actual: 1},
     "hdb_metadata did not take the write (resource_version was 1, the write returned 1); a trigger or rule on the table may change it"},
    {%Error{kind: :repeated_key, actual: "sources.0"},
     "the stored metadata holds a key more than once at sources.0; PostgreSQL and Hasura read different values of it. Repair the row by hand so each key appears once"},
    {%Error{kind: :null_character, actual: "sources.0"},
     "the stored metadata holds a \\u0000 character at sources.0, which PostgreSQL cannot store as jsonb. Repair the row by hand"},
    {%Error{kind: :inexact_document},
     "the stored metadata does not read back exactly as it is stored (a number with more digits than a float holds, or text that is not JSON), so writing it would change it. Repair the row by hand"}
  ]

  describe "message/1" do
    test "states every kind exactly" do
      for {error, message} <- @messages do
        assert Exception.message(error) == message
      end
    end

    test "covers every kind" do
      kinds = for {%Error{kind: kind}, _message} <- @messages, do: kind
      assert kinds |> Enum.uniq() |> Enum.count() == 13
    end
  end
end
