defmodule Authzura.Sources.Hasura.CatalogTest do
  use Authzura.DataCase, async: false

  alias Authzura.HasuraFixture
  alias Authzura.Sources.Hasura.Catalog
  alias Authzura.Sources.Hasura.Catalog.{Baseline, Error}

  @doc_a HasuraFixture.metadata([])
  @doc_b HasuraFixture.metadata([], source: "other")

  defp sql!(sql, params \\ []), do: HasuraFixture.rows!(Repo, sql, params)
  defp drop_catalog!, do: HasuraFixture.drop_catalog!(Repo)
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

  test "schema without hdb_metadata is :partial_catalog" do
    sql!("DROP TABLE hdb_catalog.hdb_metadata")
    assert {:error, %Error{kind: :partial_catalog}} = Catalog.baseline(Repo)
  end

  test "hdb_version 47 is :foreign_catalog_version" do
    sql!("CREATE TABLE hdb_catalog.hdb_version (version text NOT NULL)")
    sql!("INSERT INTO hdb_catalog.hdb_version VALUES ('47')")
    version = Catalog.version()

    assert {:error, %Error{kind: :foreign_catalog_version, expected: ^version, actual: "47"}} =
             Catalog.baseline(Repo)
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

defmodule Authzura.Sources.Hasura.CatalogConflictTest do
  use Authzura.CommittedCase

  alias Authzura.HasuraFixture
  alias Authzura.Model.Snapshot
  alias Authzura.Sources.Hasura
  alias Authzura.Sources.Hasura.Catalog
  alias Authzura.Sources.Hasura.Catalog.Error
  alias Authzura.Test.ReadOnlyRepo

  @doc_a HasuraFixture.metadata([])
  @doc_b HasuraFixture.metadata([], source: "other")
  @doc_other HasuraFixture.metadata([], source: "third")

  setup do
    on_exit(fn -> HasuraFixture.reset_catalog!(Repo) end)
    HasuraFixture.reset_catalog!(Repo)
    :ok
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
             "another writer created hdb_catalog at the same time; run again"

    assert [] = HasuraFixture.rows!(Repo, "SELECT 1 FROM hdb_catalog.hdb_metadata")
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
    {%Error{kind: :partial_catalog}, "hdb_catalog exists but has no hdb_metadata table"},
    {%Error{kind: :foreign_catalog_version, expected: "48", actual: "47"},
     "hdb_catalog belongs to another engine version (expected 48, found 47)"},
    {%Error{kind: :multiple_rows, expected: 1, actual: 2},
     "hdb_metadata holds 2 rows, expected at most one"},
    {%Error{kind: :unexpected_row_id, expected: 1, actual: 2},
     "hdb_metadata holds a row with id 2, expected id 1"},
    {%Error{kind: :version_conflict, expected: :absent, actual: 1},
     "hdb_metadata changed since it was read (expected resource_version :absent, found 1)"},
    {%Error{kind: :concurrent_bootstrap},
     "another writer created hdb_catalog at the same time; run again"},
    {%Error{kind: :bootstrap_privilege},
     "the metadata repo's role cannot create the hdb_catalog schema or the pgcrypto extension; " <>
       "create them as the database owner, or run once with a role that can"},
    {%Error{kind: :locked}, "the metadata row is locked by another writer; run again"}
  ]

  describe "message/1" do
    test "states every kind exactly" do
      for {error, message} <- @messages do
        assert Exception.message(error) == message
      end
    end

    test "covers every kind" do
      kinds = for {%Error{kind: kind}, _message} <- @messages, do: kind
      assert kinds |> Enum.uniq() |> Enum.count() == 8
    end
  end
end
