defmodule Mix.Tasks.Authzura.Metadata.ApplyTest do
  use Authzura.CommittedCase

  import ExUnit.CaptureIO

  alias Authzura.HasuraFixture
  alias Mix.Tasks.Authzura.Metadata.Apply

  @moduletag :tmp_dir

  @host_yaml Path.expand("../../fixtures/host_app_yaml", __DIR__)
  @dir Path.join(@host_yaml, "priv/metadata")
  @args ["--repo", "Authzura.Test.Repo", "--dir", @dir]

  setup do
    HasuraFixture.reset_catalog!(Repo)
    on_exit(fn -> HasuraFixture.reset_catalog!(Repo) end)
  end

  # The task's outcome (`:ok` or its exit value), what it printed to stdout,
  # and what it printed to stderr.
  defp run_split(args) do
    parent = self()

    errors =
      capture_io(:stderr, fn ->
        output =
          capture_io(fn -> send(parent, {:outcome, exit_of(fn -> Apply.run(args) end)}) end)

        send(parent, {:output, output})
      end)

    assert_received {:outcome, outcome}
    assert_received {:output, output}
    {outcome, output, errors}
  end

  # The task's outcome and everything it printed.
  defp run(args) do
    {outcome, output, errors} = run_split(args)
    {outcome, output <> errors}
  end

  defp exit_of(fun) do
    fun.()
    :ok
  catch
    :exit, reason -> reason
  end

  defp last_line(output),
    do: output |> String.trim_trailing() |> String.split("\n") |> List.last()

  test "--dir is required" do
    assert_raise Mix.Error, ~r/--dir is required/, fn ->
      Apply.run(["--repo", "Authzura.Test.Repo"])
    end
  end

  test "--repo is required" do
    assert_raise Mix.Error, ~r/--repo is required/, fn -> Apply.run(["--dir", @dir]) end
  end

  test "an unknown option is rejected" do
    assert_raise Mix.Error, ~r/invalid arguments/, fn -> Apply.run(@args ++ ["--nope"]) end
  end

  test "refused run exits 1 and prints the refusal to stderr" do
    assert {{:shutdown, 1}, output, errors} =
             run_split(["--repo", "Authzura.Test.Repo", "--dir", "/nonexistent"])

    assert last_line(errors) =~ ~r/^refused: /
    refute output =~ "refused: "
  end

  test "applied run exits 0 and prints the last line to stdout" do
    assert {:ok, output, ""} = run_split(@args)
    assert last_line(output) == "applied resource_version 1"
  end

  test "a second run is unchanged and --dry-run writes nothing" do
    assert {:ok, output} = run(@args ++ ["--dry-run"])
    assert last_line(output) == "dry run: 1 tables changed"
    assert {:ok, _output} = run(@args)
    assert {:ok, output} = run(@args)
    assert last_line(output) == "unchanged at resource_version 1"

    assert {:ok, output} = run(@args ++ ["--dry-run"])
    assert last_line(output) == "unchanged at resource_version 1"
  end

  test "--metadata-repo names the catalog repo" do
    assert {:ok, output} = run(@args ++ ["--metadata-repo", "Authzura.Test.OtherRepo"])
    assert last_line(output) == "applied resource_version 1"
  end

  test "--strict applies a directory without warnings" do
    assert {:ok, output, ""} = run_split(@args ++ ["--strict"])
    assert last_line(output) == "applied resource_version 1"
  end

  test "--allow-denied applies" do
    assert {:ok, output, ""} = run_split(@args ++ ["--allow-denied"])
    assert last_line(output) == "applied resource_version 1"
  end

  test "--source naming no source exits 1 with the refusal on stderr" do
    assert {{:shutdown, 1}, output, errors} = run_split(@args ++ ["--source", "other"])
    assert last_line(errors) == ~s(refused: no source named "other" in the metadata)
    refute output =~ "refused: "
  end

  test "a failed run exits 1 with the failure on stderr only" do
    Repo.query!("ALTER TABLE hdb_catalog.hdb_metadata RENAME COLUMN resource_version TO rv")

    assert {{:shutdown, 1}, output, errors} = run_split(@args)
    assert errors == "failed: database error undefined_column\n"
    refute output =~ "failed: "
  end

  test "--allow-unvalidated-sources writes a second source", %{tmp_dir: tmp_dir} do
    other = %{
      "name" => "other",
      "kind" => "postgres",
      "tables" => [%{table: {"public", "users"}}],
      "configuration" => %{
        "connection_info" => %{"database_url" => %{"from_env" => "OTHER_URL"}}
      }
    }

    articles = %{
      table: {"public", "articles"},
      select_permissions: HasuraFixture.select_permissions("user", ["id"])
    }

    dir =
      tmp_dir
      |> Path.join("metadata")
      |> HasuraFixture.write_project!(HasuraFixture.metadata([articles], sources: [other]))

    args = ["--repo", "Authzura.Test.Repo", "--dir", dir]

    assert {{:shutdown, 1}, _output, errors} = run_split(args)
    assert last_line(errors) == "refused: 2 sources; only default can be validated"

    assert {:ok, output, ""} = run_split(args ++ ["--allow-unvalidated-sources"])
    assert output =~ "unvalidated source other\n"
    assert last_line(output) == "applied resource_version 1"
  end
end
