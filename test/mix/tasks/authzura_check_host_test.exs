defmodule Mix.Tasks.Authzura.CheckHostTest do
  @moduledoc """
  Runs `mix authzura.check` the way an adopter does, from a host project
  (`test/fixtures/host_app`) whose repo is not compiled yet, and
  `mix authzura.metadata.apply` and a release's `HostApp.Release.apply_metadata/0`
  (which starts a separate metadata repo) from `test/fixtures/host_app_yaml`. Slow (it compiles the dependencies once,
  and once more for the release), so it is excluded by default:

      mix test --only host_app
  """
  use Authzura.CommittedCase

  alias Authzura.HasuraFixture

  @moduletag :host_app
  @moduletag timeout: 600_000

  @host Path.expand("../../fixtures/host_app", __DIR__)
  @host_yaml Path.expand("../../fixtures/host_app_yaml", __DIR__)
  # `MIX_ENV=prod mix release` output, under the fixture's own build path.
  @host_yaml_release Path.expand("../../../_build/host_app_yaml/prod/rel/host", __DIR__)

  # The host builds into its own build path and connects to the test
  # database. A release reads its `config.exs` values at build time, so the
  # same database variables are passed when building it and when running it.
  defp host_env,
    do: [
      {"MIX_BUILD_PATH", nil},
      {"AUTHZURA_TEST_PORT", to_string(Repo.config()[:port])},
      {"AUTHZURA_TEST_DATABASE", Repo.config()[:database]}
    ]

  defp mix_task(host, task_args, mix_env \\ "dev") do
    System.cmd(System.find_executable("mix"), task_args,
      cd: host,
      env: [{"MIX_ENV", mix_env} | host_env()],
      stderr_to_stdout: true
    )
  end

  test "resolves --repo in a host app whose modules are compiled by the task itself" do
    HasuraFixture.put_metadata!(
      Repo,
      HasuraFixture.metadata([
        %{
          table: {"public", "articles"},
          select_permissions: HasuraFixture.select_permissions("user", ["id", "title"])
        }
      ])
    )

    {output, status} = mix_task(@host, ["authzura.check", "--repo", "Host.Repo"])

    assert output =~ "1 select permissions"
    assert status == 0
  end

  describe "authzura.metadata.apply" do
    test "without yaml_elixir exits 1 with the dependency message" do
      {output, status} =
        mix_task(@host, [
          "authzura.metadata.apply",
          "--repo",
          "Host.Repo",
          "--dir",
          "priv/metadata"
        ])

      assert output =~
               ~s(Authzura's Hasura metadata reader needs {:yaml_elixir, "~> 2.12"} in your deps)

      assert status == 1
    end

    test "with yaml_elixir applies a metadata directory and exits 0" do
      reset_catalog!()
      args = ["authzura.metadata.apply", "--repo", "Host.Repo", "--dir", "priv/metadata"]

      {output, status} = mix_task(@host_yaml, args)
      assert output =~ "applied resource_version 1\n"
      assert status == 0

      {output, status} = mix_task(@host_yaml, args)
      assert output =~ "unchanged at resource_version 1\n"
      assert status == 0
    end
  end

  describe "a release's apply_metadata/0" do
    test "applies the shipped directory and halts 1 on a refusal" do
      {output, status} = mix_task(@host_yaml, ["release", "--overwrite", "--quiet"], "prod")
      assert status == 0, output

      reset_catalog!()

      {output, status} = release_eval(@host_yaml_release, "HostApp.Release.apply_metadata()")
      assert output =~ "applied resource_version 1\n"
      assert status == 0

      {output, status} = release_eval(@host_yaml_release, "HostApp.Release.apply_metadata()")
      assert output =~ "unchanged at resource_version 1\n"
      assert status == 0

      # `hdb_catalog` without `hdb_metadata` is a partial catalog the writer refuses.
      HasuraFixture.drop_catalog!(Repo)
      Repo.query!("CREATE SCHEMA hdb_catalog")

      {output, status} = release_eval(@host_yaml_release, "HostApp.Release.apply_metadata()")
      assert output =~ "refused: hdb_catalog exists but has no hdb_metadata table"
      assert status == 1
    end
  end

  defp reset_catalog! do
    HasuraFixture.reset_catalog!(Repo)
    on_exit(fn -> HasuraFixture.reset_catalog!(Repo) end)
  end

  defp release_eval(release, expression) do
    System.cmd(Path.join([release, "bin", "host"]), ["eval", expression],
      env: host_env(),
      stderr_to_stdout: true
    )
  end
end
