defmodule Authzura.Parity.MetadataMigrationsParityTest do
  @moduledoc """
  Proves that metadata made only by migrations is metadata Hasura v2.51.6
  accepts and stores unchanged.

  A fresh engine first boots on an empty database and seeds its catalog
  row (the `default` source, no tables), as on a new development setup.
  With the `migratable` fixture's schema added, the converter writes the
  fixture's baseline migration, which writes over that seeded row, and two
  helper migrations follow: one replaces a permission and one drops
  another. Every migration runs through `Ecto.Migrator`. The engine then
  boots again on that database. It must report consistent metadata, and
  its export must equal the stored row.

  The comparison is against the row the migrations wrote, never one read
  after the engine ran, and holds exactly except for the order of
  `role_set` and `connection_set` members
  (`Authzura.Parity.MetadataApply.sort_hash_sets/1`).

  Opt-in and destructive, like the rest of the parity suite (see
  `Authzura.ParityCase`). The fresh-engine database
  and service are removed when the test ends.
  """
  use Authzura.ParityCase

  import ExUnit.CaptureIO

  alias Authzura.{HasuraFixture, MigrationHelpers}
  alias Authzura.Parity.{Hasura, MetadataApply}
  alias Authzura.Sources.Hasura.Transition
  alias Authzura.Test.ParityFreshRepo
  alias Mix.Tasks.Authzura.Metadata.Convert

  @moduletag timeout: 300_000

  @migratable Path.expand("../fixtures/metadata/migratable/metadata", __DIR__)
  @t1 {"public", "t1"}
  @replace_version 29_991_231_000_001
  @drop_version 29_991_231_000_002

  setup_all do
    :ok = MetadataApply.create_fresh!()

    on_exit(fn ->
      :ok = MetadataApply.stop_fresh_hasura!()
      :ok = MetadataApply.drop_fresh!()
    end)
  end

  test "a baseline and two helper migrations store what the engine exports" do
    start_supervised!({ParityFreshRepo, url: MetadataApply.fresh_url(), pool_size: 2, log: false})
    seed_catalog!()
    MetadataApply.migrate_supported!(ParityFreshRepo)

    migrate_baseline!()
    {baselined, 2} = HasuraFixture.stored!(ParityFreshRepo)

    editor = Transition.get(baselined, {:permission, "default", @t1, :select, "editor"})
    inserter = Transition.get(baselined, {:permission, "default", @t1, :insert, "user"})

    migrate!(@replace_version, "ReplacePermission", """
    replace_permission("public.t1", :select, "editor",
      from: #{inspect(editor)},
      to: #{inspect(put_in(editor, ["permission", "limit"], 50))}
    )
    """)

    migrate!(@drop_version, "DropPermission", """
    replace_permission("public.t1", :insert, "user", from: #{inspect(inserter)}, to: :absent)
    """)

    {written, _version} = HasuraFixture.stored!(ParityFreshRepo)
    assert Transition.get(written, {:permission, "default", @t1, :insert, "user"}) == :absent

    limits =
      written
      |> get_in(table_path("select_permissions", "editor", "permission", "limit"))
      |> List.flatten()

    assert limits == [50]

    :ok = MetadataApply.start_fresh_hasura!()
    target = Hasura.fresh_target()

    assert :ok = Hasura.await_healthy(target)
    assert {:ok, report} = Hasura.inconsistent_metadata(target)
    assert %{"is_consistent" => true} = report, "inconsistent metadata: #{inspect(report)}"
    assert {:ok, exported} = Hasura.export_metadata(target)
    assert MetadataApply.sort_hash_sets(exported) == MetadataApply.sort_hash_sets(written)
  end

  # Boots the engine on the empty database, so it seeds its catalog row, and
  # stops it again.
  defp seed_catalog! do
    :ok = MetadataApply.start_fresh_hasura!()
    assert :ok = Hasura.await_healthy(Hasura.fresh_target())
    :ok = MetadataApply.stop_fresh_hasura!()

    assert {%{"sources" => [%{"name" => "default", "tables" => []}]}, 1} =
             HasuraFixture.stored!(ParityFreshRepo)
  end

  # Converts the fixture into a baseline migration and runs it. The fresh
  # database is dropped when the module ends, so no version is forgotten (a
  # `nil` repo).
  defp migrate_baseline! do
    argv = ["--repo", inspect(ParityFreshRepo), "--dir", @migratable]

    capture_io(fn ->
      igniter = Igniter.compose_task(Igniter.Test.test_project(), Convert, argv)
      migration = MigrationHelpers.compile_created!(igniter, nil)
      assert :ok = MigrationHelpers.up(ParityFreshRepo, migration)
    end)
  end

  defp migrate!(version, name, body) do
    migration =
      MigrationHelpers.compile!(nil, "#{version}_#{Macro.underscore(name)}.exs", """
      defmodule Authzura.Parity.MetadataMigrations.#{name} do
        use Ecto.Migration
        use Authzura.Migration

        def change do
          #{body}
        end
      end
      """)

    assert :ok = MigrationHelpers.up(ParityFreshRepo, migration)
  end

  defp table_path(section, role, key, field) do
    [
      "sources",
      Access.at(0),
      "tables",
      Access.filter(&(&1["table"]["name"] == "t1")),
      section,
      Access.filter(&(&1["role"] == role)),
      key,
      field
    ]
  end
end
