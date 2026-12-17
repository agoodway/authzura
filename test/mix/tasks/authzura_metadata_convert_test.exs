defmodule Mix.Tasks.Authzura.Metadata.ConvertTest do
  use Authzura.CommittedCase

  import Igniter.Test

  alias Authzura.{HasuraFixture, MigrationHelpers, MixTaskHelpers}
  alias Authzura.Sources.Hasura.Apply
  alias Mix.Tasks.Authzura.Metadata.Convert

  @moduletag :tmp_dir

  @fixtures Path.expand("../../fixtures/metadata", __DIR__)
  @repo "Authzura.Test.Repo"
  @baseline_module "Authzura.Test.Repo.Migrations.AuthzuraMetadataBaseline"

  @ddl [
    "CREATE TABLE public.t1 (id integer PRIMARY KEY)",
    "CREATE TABLE public.t2 (id integer PRIMARY KEY)",
    "CREATE FUNCTION public.get_t1() RETURNS SETOF public.t1 LANGUAGE sql STABLE AS 'SELECT * FROM public.t1'",
    "CREATE FUNCTION public.get_t2() RETURNS SETOF public.t2 LANGUAGE sql STABLE AS 'SELECT * FROM public.t2'"
  ]

  defp drop_tables do
    Repo.query!("DROP FUNCTION IF EXISTS public.get_t1, public.get_t2")
    Repo.query!("DROP TABLE IF EXISTS public.t1, public.t2")
  end

  defp create_tables do
    drop_tables()
    Enum.each(@ddl, &Repo.query!/1)
    on_exit(&drop_tables/0)
  end

  setup context do
    HasuraFixture.isolate_catalog!(Repo)

    project = Path.join(context.tmp_dir, "project")
    File.cp_r!(Path.join([@fixtures, "migratable", "metadata"]), project)
    {:ok, project: project, out: Path.join(context.tmp_dir, "migrations")}
  end

  defp run_task(argv, project \\ test_project()), do: Igniter.compose_task(project, Convert, argv)

  # The Igniter run for `project`, with what it printed to stdout and stderr.
  defp convert(project, igniter_project \\ test_project()) do
    MixTaskHelpers.capture_split(fn ->
      run_task(["--repo", @repo, "--dir", project], igniter_project)
    end)
  end

  defp created(igniter), do: MigrationHelpers.created_migrations(igniter)

  defp refuses(project, pattern) do
    {igniter, _output, errors} = convert(project)
    MigrationHelpers.refused(igniter, ~r/^refused: /)
    assert Enum.join(igniter.issues, "\n") <> errors =~ pattern
  end

  # Compiles the baseline the run created and runs it up. The baseline cannot
  # run down, so its version is forgotten when the test ends.
  defp migrate_up(igniter),
    do: MigrationHelpers.up(Repo, MigrationHelpers.compile_created!(igniter, Repo))

  describe "arguments" do
    test "--dir is required" do
      assert_raise Mix.Error, ~r/--dir is required/, fn -> run_task(["--repo", @repo]) end
    end

    test "--repo is required", %{project: project} do
      assert_raise Mix.Error, ~r/--repo is required/, fn -> run_task(["--dir", project]) end
    end

    test "an unknown option is rejected", %{project: project} do
      for flag <- [["--skip-actions"], ["--source", "default"], ["--migrations-path", "priv"]] do
        assert_raise Mix.Error, ~r/invalid arguments/, fn ->
          run_task(["--repo", @repo, "--dir", project] ++ flag)
        end
      end
    end
  end

  describe "converting the migratable fixture" do
    setup do
      create_tables()
    end

    test "writes a formatted baseline and lists the next steps", %{project: project, out: out} do
      assert {igniter, _output, ""} = convert(project)
      assert igniter.issues == []

      assert [{path, source}] = created(igniter)
      assert path =~ ~r"^priv/repo/migrations/[0-9]{14}_authzura_metadata_baseline[.]exs$"

      assert_has_notice(igniter, fn notice ->
        notice =~ "config :authzura, metadata: :migrations" and notice =~ "mix ecto.migrate" and
          notice =~ "create: Application.get_env(" and notice =~ "false in production" and
          not (notice =~ "change the migration to") and
          notice =~ "delete the YAML directory #{project}"
      end)

      assert source =~ "defmodule #{@baseline_module} do"
      assert source =~ "import Authzura.Migration"
      assert source =~ "baseline(["
      assert source == (source |> Code.format_string!() |> IO.iodata_to_binary()) <> "\n"

      file = Path.join(out, Path.basename(path))
      File.mkdir_p!(out)
      File.write!(file, source)
      assert {_output, 0} = System.cmd("mix", ["format", "--check-formatted", file], env: [])
    end

    test "the compiled migration stores what metadata apply stores", %{project: project} do
      assert {igniter, _output, ""} = convert(project)
      assert :ok = migrate_up(igniter)
      {converted, 1} = HasuraFixture.stored!(Repo)

      HasuraFixture.reset_catalog!(Repo)

      assert %Apply.Result{status: :applied} =
               Apply.run(project, repo: Repo, data_repo: Repo, output: fn _line -> :ok end)

      assert {^converted, 1} = HasuraFixture.stored!(Repo)
    end

    test "up on a database apply already maintains writes nothing", %{project: project} do
      assert %Apply.Result{status: :applied} =
               Apply.run(project, repo: Repo, data_repo: Repo, output: fn _line -> :ok end)

      stored = HasuraFixture.stored!(Repo)

      assert {igniter, _output, ""} = convert(project)

      assert MigrationHelpers.capture_info_log(fn -> assert :ok = migrate_up(igniter) end) =~
               "already matches"

      assert stored == HasuraFixture.stored!(Repo)
    end
  end

  describe "refusals write no file" do
    setup do
      create_tables()
    end

    test "inherited roles" do
      project = Path.join([@fixtures, "supported", "metadata"])
      refuses(project, ~r/inherited_roles/)
    end

    test "an inline credential in the source, with the way out and without the value", %{
      project: project
    } do
      file = Path.join([project, "databases", "databases.yaml"])

      File.write!(
        file,
        String.replace(
          File.read!(file),
          "database_url:\n        from_env: HASURA_GRAPHQL_DATABASE_URL",
          "database_url: postgres://app:marker_value@db/app",
          global: false
        )
      )

      {igniter, output, errors} = convert(project)
      MigrationHelpers.refused(igniter, ~r/^refused: .*credential inline/)

      assert Enum.any?(igniter.issues, &(&1 =~ ~s|System.fetch_env!("NAME")|))
      refute Enum.join(igniter.issues, "\n") <> output <> errors =~ "marker_value"
    end

    test "a failed replay names the place", %{project: project} do
      file = Path.join([project, "databases", "default", "functions", "public_get_t1.yaml"])
      File.write!(file, File.read!(file) <> "  - role: user\n")

      refuses(
        project,
        ~r/rebuild the normalized document.*get_t1.*function permission for role user/s
      )
    end

    test "actions", %{project: project} do
      File.write!(Path.join(project, "actions.yaml"), """
      actions:
        - name: ping
          definition:
            kind: synchronous
            handler: http://localhost
      custom_types:
        enums: []
        input_objects: []
        objects: []
        scalars: []
      """)

      refuses(project, ~r/actions are not supported/)
    end

    test "custom types", %{project: project} do
      File.write!(Path.join(project, "actions.yaml"), """
      actions: []
      custom_types:
        enums:
          - name: Color
            values:
              - value: red
        input_objects: []
        objects: []
        scalars: []
      """)

      refuses(project, ~r/custom_types are not supported/)
    end

    test "an actions graphql file", %{project: project} do
      File.write!(Path.join(project, "actions.graphql"), "type Mutation { ping: String }\n")
      refuses(project, ~r/actions are not supported/)
    end

    for {file, content, section} <- [
          {"remote_schemas.yaml", "- name: remote\n  definition:\n    url: http://localhost\n",
           "remote_schemas"},
          {"query_collections.yaml", "- name: queries\n  definition:\n    queries: []\n",
           "query_collections"},
          {"cron_triggers.yaml",
           "- name: job\n  webhook: http://localhost\n  schedule: '* * * * *'\n",
           "cron_triggers"},
          {"rest_endpoints.yaml", "- name: endpoint\n  url: ep\n  methods: [GET]\n",
           "rest_endpoints"}
        ] do
      test "#{section}", %{project: project} do
        File.write!(Path.join(project, unquote(file)), unquote(content))
        refuses(project, ~r/#{unquote(section)}/)
      end
    end

    test "a stored row holding an unsupported section", %{project: project} do
      HasuraFixture.put_metadata!(Repo, %{
        "version" => 3,
        "sources" => [],
        "cron_triggers" => [%{"name" => "job"}]
      })

      refuses(project, ~r/cron_triggers/)
    end

    test "a baseline migration that already exists", %{project: project} do
      existing = "priv/repo/migrations/20200101000000_authzura_metadata_baseline.exs"
      content = "defmodule #{@baseline_module} do\n  use Ecto.Migration\nend\n"

      {igniter, _output, _errors} = convert(project, test_project(files: %{existing => content}))

      MigrationHelpers.refused(igniter, ~r/^refused: .*already exists/)
    end

    test "metadata managed by migrations", %{project: project} do
      Application.put_env(:authzura, :metadata, :migrations)
      on_exit(fn -> Application.delete_env(:authzura, :metadata) end)

      refuses(project, ~r/refused: metadata is managed by migrations/)
    end

    test "a configured source with no matching name", %{project: project} do
      Application.put_env(:authzura, :metadata_source, "nope")
      on_exit(fn -> Application.delete_env(:authzura, :metadata_source) end)

      refuses(project, ~r/refused: no source named "nope"/)
    end
  end

  test "a deny refuses and writes no file", %{project: project} do
    # The fixture's tables do not exist in this database.
    drop_tables()

    {igniter, output, _errors} = convert(project)
    assert output =~ "deny"
    MigrationHelpers.refused(igniter, ~r/^refused: \d+ denied/)
  end
end
