defmodule Authzura.Parity.MetadataBaselineParityTest do
  @moduledoc """
  Proves that the baseline path and the dump meet a catalog Hasura v2.51.6
  wrote, and that Hasura accepts a catalog the baseline created.

    * `create: false` confirms a row the engine wrote back in its own
      serialization, and writes nothing
    * a catalog the baseline created on an empty database boots the engine
      consistent, and the engine exports the stored row
    * the dump reads the row the engine wrote, and a second run of it finds
      the files current
    * a database that holds only the source the engine seeds is confirmed by
      its own baseline and dumped

  Opt-in and destructive, like the rest of the parity suite (see
  `Authzura.ParityCase`). The fresh-engine database and service are removed
  when the test ends. These cases are run before a release, not by the
  default run.
  """
  use Authzura.ParityCase

  import ExUnit.CaptureIO

  alias Authzura.{HasuraFixture, MigrationHelpers}
  alias Authzura.Parity.{Hasura, MetadataApply}
  alias Authzura.Sources.Hasura.{Dump, MigrationRunner, Normalize, Project}
  alias Authzura.Sources.Hasura.Transition.Baseline
  alias Authzura.Test.ParityFreshRepo
  alias Mix.Tasks.Authzura.Metadata.Convert

  @moduletag :tmp_dir
  @moduletag timeout: 300_000

  @migratable Path.expand("../fixtures/metadata/migratable/metadata", __DIR__)

  setup do
    :ok = MetadataApply.create_fresh!()

    on_exit(fn ->
      :ok = MetadataApply.stop_fresh_hasura!()
      :ok = MetadataApply.drop_fresh!()
    end)

    start_supervised!({ParityFreshRepo, url: MetadataApply.fresh_url(), pool_size: 2, log: false})
    MetadataApply.migrate_supported!(ParityFreshRepo)
    :ok
  end

  test "create: false confirms the row the engine wrote back" do
    seed_catalog!()
    written = migrate_baseline!()

    engine_written = engine_rewrites!(written)
    before = HasuraFixture.stored!(ParityFreshRepo)

    # A takeover converts the directory again with the engine's row as the
    # normalizer's baseline, so members the engine stores in another order
    # keep that order.
    {:ok, candidate} = Project.read(@migratable)
    {:ok, document} = Normalize.document(candidate, engine_written)

    assert {:ok, :ok} = confirm(Baseline.steps(document))
    assert before == HasuraFixture.stored!(ParityFreshRepo)
  end

  test "a catalog the baseline created boots the engine consistent" do
    written = migrate_baseline!()

    :ok = MetadataApply.start_fresh_hasura!()
    target = Hasura.fresh_target()

    assert :ok = Hasura.await_healthy(target)
    assert {:ok, %{"is_consistent" => true}} = Hasura.inconsistent_metadata(target)
    assert {:ok, exported} = Hasura.export_metadata(target)
    assert MetadataApply.sort_hash_sets(exported) == MetadataApply.sort_hash_sets(written)
  end

  test "the dump reads the engine's row and finds its own files current", %{tmp_dir: tmp_dir} do
    seed_catalog!()
    engine_written = engine_rewrites!(migrate_baseline!())
    dir = Path.join(tmp_dir, "dump")
    quiet = [source_name: "default", output: fn _line -> :ok end]

    assert {:ok, count} = Dump.write(ParityFreshRepo, dir, quiet)
    assert count > 1
    assert :ok = Dump.check(ParityFreshRepo, dir, quiet)
    assert {:ok, _files} = Dump.files(engine_written, "default")
  end

  test "a database that holds only the seeded source is confirmed and dumped", %{tmp_dir: tmp_dir} do
    seed_catalog!()
    {seeded, 1} = HasuraFixture.stored!(ParityFreshRepo)

    assert {:ok, :ok} = confirm(Baseline.steps(seeded))
    assert {^seeded, 1} = HasuraFixture.stored!(ParityFreshRepo)

    dir = Path.join(tmp_dir, "dump")
    quiet = [source_name: "default", output: fn _line -> :ok end]
    assert {:ok, 1} = Dump.write(ParityFreshRepo, dir, quiet)
  end

  # `create: false` against the row, in a transaction as a migration runs it.
  defp confirm(steps) do
    ParityFreshRepo.transaction(fn ->
      MigrationRunner.run_baseline(ParityFreshRepo, steps, "default", create: false)
    end)
  end

  # Boots the engine on the empty database, so it seeds its catalog row, and
  # stops it again.
  defp seed_catalog! do
    :ok = MetadataApply.start_fresh_hasura!()
    assert :ok = Hasura.await_healthy(Hasura.fresh_target())
    :ok = MetadataApply.stop_fresh_hasura!()
    assert {%{"sources" => [%{"name" => "default"}]}, 1} = HasuraFixture.stored!(ParityFreshRepo)
  end

  # Converts the fixture into a baseline migration and runs it; returns the
  # row it wrote.
  defp migrate_baseline! do
    argv = ["--repo", inspect(ParityFreshRepo), "--dir", @migratable]

    capture_io(fn ->
      igniter = Igniter.compose_task(Igniter.Test.test_project(), Convert, argv)
      migration = MigrationHelpers.compile_created!(igniter, nil)
      assert :ok = MigrationHelpers.up(ParityFreshRepo, migration)
    end)

    {written, _version} = HasuraFixture.stored!(ParityFreshRepo)
    written
  end

  # Has the engine replace the row with its own serialization of `written`,
  # then returns the row it left.
  defp engine_rewrites!(written) do
    :ok = MetadataApply.start_fresh_hasura!()
    target = Hasura.fresh_target()
    assert :ok = Hasura.await_healthy(target)
    assert :ok = Hasura.replace_metadata(written, target)
    :ok = MetadataApply.stop_fresh_hasura!()

    {engine_written, _version} = HasuraFixture.stored!(ParityFreshRepo)
    engine_written
  end
end
