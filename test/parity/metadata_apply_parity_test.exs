defmodule Authzura.Parity.MetadataApplyParityTest do
  @moduledoc """
  Proves that `Authzura.Sources.Hasura.Apply.run/2` stores what Hasura
  v2.51.6 stores.

  Each metadata directory is applied with the writer, and the row it wrote
  is kept. The engine then reloads it and must find it consistent and export
  that row. Hasura's own `replace_metadata` of the row must store it again
  unchanged, and a second apply over the engine-written row must be
  `:unchanged`. The supported-sections fixture carries the empty
  `actions.yaml` and `actions.graphql` the Hasura CLI exports, applied
  without `:skip_actions`.

  `reload_metadata` and `replace_metadata` both make the engine write its own
  serialization back, so the comparisons are against the row the writer
  wrote, never the one read after the engine ran. They hold exactly except
  for the order of `role_set` and `connection_set` members, which the engine
  stores in hash order (`Authzura.Parity.MetadataApply.sort_hash_sets/1`);
  the second apply then adopts that order.

  The fresh-engine case bootstraps the catalog of an empty database with the
  writer, starts `docker-compose.yml`'s `hasura_fresh` on it, and requires a
  healthy, consistent engine (`AUTHZURA_PARITY_FRESH_HASURA_URL`, required).

  Opt-in and destructive, like the rest of the parity suite (see
  `Authzura.ParityCase`). It restores the fixture metadata when it is done.
  """
  use Authzura.ParityCase

  alias Authzura.HasuraFixture
  alias Authzura.Parity.{Hasura, MetadataApply}
  alias Authzura.Sources.Hasura.Apply
  alias Authzura.Sources.Hasura.Apply.Result
  alias Authzura.Test.{ParityFreshRepo, ParityRepo}

  @moduletag :tmp_dir
  @moduletag timeout: 300_000

  @supported Path.expand("../fixtures/metadata/supported/metadata", __DIR__)
  @staff_role_set ["editor", "user"]
  @connection_set_names ["replica_b", "replica_a"]
  @query_root_fields ["select", "select_aggregate", "select_by_pk"]
  @subscription_root_fields ["select", "select_stream", "select_aggregate", "select_by_pk"]

  setup_all do
    MetadataApply.migrate_supported!(ParityRepo)
    on_exit(fn -> :ok = Hasura.replace_metadata(Fixture.metadata()) end)
  end

  describe "the writer matches the engine" do
    test "for the supported-sections fixture" do
      # Its inherited roles are denied by Authzura's reader, not by the
      # writer, which stores them as Hasura does.
      exported = assert_round_trip(@supported, allow_denied: true)

      # The engine's hash order of the text-hashed sets; a different order
      # means a Hasura or hashable change that Normalize's stored-order rule
      # must be checked against.
      assert %{"role_set" => @staff_role_set} =
               Enum.find(exported["inherited_roles"], &(&1["role_name"] == "staff"))

      assert %{"sources" => [%{"configuration" => %{"connection_set" => set}}]} = exported
      assert Enum.map(set, & &1["name"]) == @connection_set_names

      # The engine's hash order of the root field enums, with every member
      # present; Normalize writes this order.
      assert root_fields(exported, "t2", "user", "query_root_fields") == @query_root_fields

      assert root_fields(exported, "t2", "editor", "subscription_root_fields") ==
               @subscription_root_fields
    end

    test "for the parity fixture's metadata", %{tmp_dir: tmp_dir} do
      tmp_dir
      |> Path.join("metadata")
      |> HasuraFixture.write_project!(Fixture.metadata())
      |> assert_round_trip()
    end
  end

  describe "a fresh engine" do
    setup do
      :ok = MetadataApply.create_fresh!()

      on_exit(fn ->
        :ok = MetadataApply.stop_fresh_hasura!()
        :ok = MetadataApply.drop_fresh!()
      end)
    end

    test "boots consistent on a catalog the writer bootstrapped", %{tmp_dir: tmp_dir} do
      start_supervised!(
        {ParityFreshRepo, url: MetadataApply.fresh_url(), pool_size: 2, log: false}
      )

      Fixture.migrate!(ParityFreshRepo)
      dir = tmp_dir |> Path.join("metadata") |> HasuraFixture.write_project!(Fixture.metadata())

      assert %Result{status: :applied, resource_version: 1} = apply!(dir, ParityFreshRepo)
      {written, 1} = HasuraFixture.stored!(ParityFreshRepo)

      :ok = MetadataApply.start_fresh_hasura!()
      target = Hasura.fresh_target()

      assert :ok = Hasura.await_healthy(target)
      assert_consistent(target)
      assert {:ok, exported} = Hasura.export_metadata(target)
      assert_same(exported, written)
    end
  end

  # Returns the engine's export.
  defp assert_round_trip(dir, opts \\ []) do
    assert %Result{status: status} = apply!(dir, ParityRepo, opts)
    assert status in [:applied, :unchanged]
    {written, _version} = HasuraFixture.stored!(ParityRepo)

    :ok = Hasura.reload_metadata()
    assert_consistent(Hasura.parity_target())
    assert {:ok, exported} = Hasura.export_metadata()
    assert_same(exported, written)

    :ok = Hasura.replace_metadata(written)
    {replaced, _version} = HasuraFixture.stored!(ParityRepo)
    assert_same(replaced, written)
    assert %Result{status: :unchanged} = apply!(dir, ParityRepo, opts)
    exported
  end

  # A root field list of `role`'s select permission on `public.<table>`.
  defp root_fields(%{"sources" => [%{"tables" => tables}]}, table, role, key) do
    %{"select_permissions" => permissions} =
      Enum.find(tables, &(&1["table"] == %{"schema" => "public", "name" => table}))

    %{"permission" => %{^key => fields}} = Enum.find(permissions, &(&1["role"] == role))
    fields
  end

  defp assert_same(engine, written),
    do: assert(MetadataApply.sort_hash_sets(engine) == MetadataApply.sort_hash_sets(written))

  defp assert_consistent(target) do
    assert {:ok, report} = Hasura.inconsistent_metadata(target)
    assert %{"is_consistent" => true} = report, "inconsistent metadata: #{inspect(report)}"
  end

  defp apply!(dir, repo, opts \\ []),
    do: Apply.run(dir, [repo: repo, data_repo: repo, output: fn _line -> :ok end] ++ opts)
end
