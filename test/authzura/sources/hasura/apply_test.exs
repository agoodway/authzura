defmodule Authzura.Sources.Hasura.ApplyTest do
  use Authzura.CommittedCase

  import ExUnit.CaptureIO
  import ExUnit.CaptureLog

  alias Authzura.{HasuraFixture, TelemetryHelper}
  alias Authzura.Sources.Hasura.Apply
  alias Authzura.Sources.Hasura.Apply.Result
  alias Authzura.Sources.Hasura.Catalog.{Baseline, Error}
  alias Authzura.Sources.Hasura.Normalize
  alias Authzura.Sources.Hasura.Project
  alias Authzura.Test.LogRepo

  # Data repos whose read transaction raises a database error.
  defmodule PrivilegeErrorRepo do
    @moduledoc false
    def transaction(_fun),
      do: raise(%Postgrex.Error{postgres: %{code: :insufficient_privilege, message: "denied"}})
  end

  defmodule DisconnectedRepo do
    @moduledoc false
    def transaction(_fun), do: raise(DBConnection.ConnectionError, "connection lost")
  end

  @moduletag :tmp_dir

  @users {"public", "users"}
  @articles {"public", "articles"}

  setup %{tmp_dir: tmp_dir} do
    HasuraFixture.reset_catalog!(Repo)
    {:ok, dir: Path.join(tmp_dir, "metadata"), parent: self()}
  end

  defp clean_articles do
    %{
      table: @articles,
      select_permissions: HasuraFixture.select_permissions("user", ["id", "title"])
    }
  end

  defp users(roles) do
    %{
      table: @users,
      select_permissions: Enum.flat_map(roles, &HasuraFixture.select_permissions(&1, ["id"]))
    }
  end

  defp denied_users do
    %{
      table: @users,
      select_permissions:
        HasuraFixture.select_permissions("editor", ["id"], %{"nonexistent" => %{"_eq" => 1}})
    }
  end

  # A select permission whose computed field validation reports as one warning.
  defp warned_articles do
    %{
      table: @articles,
      select_permissions: [
        %{
          role: "user",
          permission: %{columns: ["id"], filter: %{}, computed_fields: ["total"]}
        }
      ],
      computed_fields: [
        %{name: "total", definition: %{function: %{schema: "public", name: "total"}}}
      ]
    }
  end

  defp tables, do: [clean_articles(), users(["editor"])]

  # Writes a metadata directory whose one source holds `tables`.
  defp project!(dir, tables),
    do: HasuraFixture.write_project!(dir, HasuraFixture.metadata(tables))

  defp apply!(dir, opts \\ []) do
    parent = self()
    output = fn line -> send(parent, {:out, line}) end
    Apply.run(dir, Keyword.merge([repo: Repo, data_repo: Repo, output: output], opts))
  end

  defp lines(acc \\ []) do
    receive do
      {:out, line} -> lines([line | acc])
    after
      0 -> Enum.reverse(acc)
    end
  end

  describe "the metadata switch" do
    test "run/2 refuses before reading the directory and writes nothing", %{dir: dir} do
      HasuraFixture.put_metadata!(Repo, HasuraFixture.metadata([]), 7)
      stored = HasuraFixture.stored!(Repo)

      # A read of this directory would fail with a project error.
      File.mkdir_p!(dir)
      File.write!(Path.join(dir, "version.yaml"), "version: [unclosed")

      assert %Result{status: :refused, error: :managed_by_migrations} =
               result = apply!(dir, metadata: :migrations)

      assert Result.exit_code(result) == 1
      assert stored == HasuraFixture.stored!(Repo)

      assert lines() == [
               "refused: metadata is managed by migrations (config :authzura, metadata: :migrations)"
             ]
    end

    test "prepare/2 refuses too" do
      parent = self()

      assert {:error, :reported} =
               Apply.prepare(%{"version" => 3, "sources" => []},
                 repo: Repo,
                 data_repo: Repo,
                 metadata: :migrations,
                 output: fn line -> send(parent, {:out, line}) end
               )

      assert lines() == [
               "refused: metadata is managed by migrations (config :authzura, metadata: :migrations)"
             ]
    end

    test "prepare/2 returns the stored baseline, the normalized document and diagnostics" do
      assert {:ok, %{baseline: %Baseline{}, document: %{"sources" => [_]}, diagnostics: []}} =
               Apply.prepare(HasuraFixture.metadata([]),
                 repo: Repo,
                 data_repo: Repo,
                 metadata: :directory,
                 output: fn _line -> :ok end
               )
    end

    test "any other setting leaves the directory path alone", %{dir: dir} do
      project!(dir, tables())

      assert %Result{status: :applied} = apply!(dir, metadata: :directory)
    end
  end

  describe "run/2" do
    test "applies a project to the test catalog", %{dir: dir} do
      project!(dir, tables())

      assert %Result{status: :applied, resource_version: 1, diagnostics: []} = apply!(dir)
      assert {%{"version" => 3}, 1} = HasuraFixture.stored!(Repo)
      assert List.last(lines()) == "applied resource_version 1"
    end

    test "a second run is unchanged", %{dir: dir} do
      project!(dir, tables())
      apply!(dir)
      lines()

      assert %Result{status: :unchanged, resource_version: 1} = result = apply!(dir)
      assert Result.exit_code(result) == 0
      assert List.last(lines()) == "unchanged at resource_version 1"
    end

    test "a deny refuses and writes nothing", %{dir: dir} do
      HasuraFixture.put_metadata!(Repo, HasuraFixture.metadata([]), 7)
      project!(dir, [denied_users()])

      assert %Result{status: :refused, diagnostics: [_ | _]} = result = apply!(dir)
      assert Result.exit_code(result) == 1
      assert {%{"sources" => [%{"tables" => []}]}, 7} = HasuraFixture.stored!(Repo)
      assert List.last(lines()) == "refused: 1 denied"
    end

    test "an unknown key in a permission refuses and writes nothing", %{dir: dir} do
      HasuraFixture.put_metadata!(Repo, HasuraFixture.metadata([]), 7)

      table = %{
        table: @articles,
        select_permissions: [
          %{role: "user", permission: %{columns: ["id"], filter: %{}, chekc: %{"id" => 1}}}
        ]
      }

      project!(dir, [table])

      assert %Result{status: :refused, error: %Normalize.Error{kind: :invalid, path: path}} =
               apply!(dir)

      assert path == [
               "sources",
               "default",
               "tables",
               "public.articles",
               "select_permissions",
               "user",
               "permission"
             ]

      assert List.last(lines()) =~ "unexpected keys in a permission"
      assert {%{"sources" => [%{"tables" => []}]}, 7} = HasuraFixture.stored!(Repo)
    end

    test "an object name with an unknown key refuses and writes nothing", %{dir: dir} do
      HasuraFixture.put_metadata!(Repo, HasuraFixture.metadata([]), 7)

      project!(dir, [%{table: %{name: "users", shcema: "audit"}}])

      assert %Result{status: :refused, error: %Normalize.Error{kind: :invalid}} = apply!(dir)
      assert List.last(lines()) =~ "unexpected keys in an object name"
      refute Enum.any?(lines(), &(&1 =~ "shcema"))
      assert {%{"sources" => [%{"tables" => []}]}, 7} = HasuraFixture.stored!(Repo)
    end

    test "allow_denied writes and reports the denies", %{dir: dir} do
      project!(dir, [denied_users()])

      assert %Result{status: :applied, resource_version: version, diagnostics: diagnostics} =
               apply!(dir, allow_denied: true)

      denied = Enum.count(diagnostics, &(&1.severity == :deny))
      assert denied > 0
      assert List.last(lines()) == "applied resource_version #{version} with #{denied} denied"
    end

    test "strict refuses on a warning", %{dir: dir} do
      project!(dir, [warned_articles()])

      assert %Result{
               status: :applied,
               diagnostics: [%{severity: :warning, reason: {:unsupported, :computed_fields}}]
             } =
               apply!(dir, dry_run: false)

      HasuraFixture.reset_catalog!(Repo)
      lines()

      assert %Result{status: :refused} = apply!(dir, strict: true)
      assert List.last(lines()) == "refused: 1 warnings"
      assert [] = HasuraFixture.rows!(Repo, "SELECT 1 FROM hdb_catalog.hdb_metadata")
    end

    test "event_triggers on a table refuses naming it", %{dir: dir} do
      trigger = %{
        name: "audit",
        definition: %{insert: %{columns: "*"}},
        webhook: "https://secret.example/hook"
      }

      project!(dir, [Map.put(clean_articles(), :event_triggers, [trigger])])

      assert %Result{
               status: :refused,
               error: %Normalize.Error{kind: :unsupported_section, side: :candidate, path: path}
             } = apply!(dir)

      assert "public.articles" in path
      assert List.last(path) == "event_triggers"
      output = Enum.join(lines(), "\n")
      assert output =~ "event_triggers"
      refute output =~ "secret.example"
    end

    test "an unknown source is refused", %{dir: dir} do
      project!(dir, tables())

      assert %Result{status: :refused, error: :source_not_found} =
               apply!(dir, source_name: "missing")
    end

    test "dry_run lists changed sections and tables without writing", %{dir: dir} do
      project!(dir, tables())

      assert %Result{
               status: :dry_run,
               changed: %{sections: sections, tables: ["public.articles", "public.users"]}
             } = apply!(dir, dry_run: true)

      assert "sources" in sections
      assert [] = HasuraFixture.rows!(Repo, "SELECT 1 FROM hdb_catalog.hdb_metadata")
      assert List.last(lines()) == "dry run: 2 tables changed"
    end

    test "a refused dry run still previews changes and removed grants", %{dir: dir} do
      HasuraFixture.put_metadata!(Repo, HasuraFixture.metadata(tables()), 5)

      denied_articles = %{
        table: @articles,
        select_permissions:
          HasuraFixture.select_permissions("user", ["id"], %{"nonexistent" => %{"_eq" => 1}})
      }

      project!(dir, [denied_articles, %{table: @users}])

      assert %Result{
               status: :refused,
               changed: %{tables: ["public.articles", "public.users"]},
               widened: [{"user", "public.articles", :select, :filter_changed}]
             } = result = apply!(dir, dry_run: true)

      assert result.removed_grants == [{"editor", "public.users", :select}]
      output = lines()
      assert "changed table public.users" in output
      assert "removed editor public.users select" in output
      assert List.last(output) == "refused: 1 denied"
      assert {_document, 5} = HasuraFixture.stored!(Repo)
    end

    test "a database error from the catalog is reported as a bounded kind", %{dir: dir} do
      project!(dir, tables())
      on_exit(fn -> HasuraFixture.reset_catalog!(Repo) end)

      HasuraFixture.rows!(
        Repo,
        "ALTER TABLE hdb_catalog.hdb_metadata RENAME COLUMN resource_version TO rv"
      )

      assert %Result{status: :failed, error: {:exception, Postgrex.Error}} = result = apply!(dir)
      assert Result.exit_code(result) == 1
      assert List.last(lines()) == "failed: database error undefined_column"
    end

    test "a database error during validation names its Postgres code", %{dir: dir} do
      project!(dir, tables())

      assert %Result{status: :failed, error: {:exception, Postgrex.Error}} =
               apply!(dir, data_repo: __MODULE__.PrivilegeErrorRepo)

      assert List.last(lines()) == "failed: database error insufficient_privilege"
    end

    test "a lost connection during validation is a database connection error", %{dir: dir} do
      project!(dir, tables())

      assert %Result{status: :failed, error: {:exception, DBConnection.ConnectionError}} =
               apply!(dir, data_repo: __MODULE__.DisconnectedRepo)

      assert List.last(lines()) == "failed: database connection error"
    end

    test "queries carrying the document are neither logged nor in telemetry", %{dir: dir} do
      start_supervised!(LogRepo)

      TelemetryHelper.forward!(
        "apply-sentinel",
        [[:authzura, :test, :repo, :query], [:authzura, :test, :log_repo, :query]],
        caller_only: true
      )

      HasuraFixture.drop_catalog!(Repo)
      secret = "postgres://user:sentinel-secret@db.example/app"

      HasuraFixture.metadata(tables())
      |> update_in(["sources", Access.at(0), "configuration", "connection_info"], fn info ->
        Map.put(info, "database_url", secret)
      end)
      |> then(&HasuraFixture.write_project!(dir, &1))

      log =
        capture_log(fn ->
          assert %Result{status: :dry_run} = apply!(dir, repo: LogRepo, dry_run: true)
          assert %Result{status: :applied} = apply!(dir, repo: LogRepo)
          assert %Result{status: :unchanged} = apply!(dir, repo: LogRepo)
        end)

      refute log =~ "sentinel-secret"
      events = TelemetryHelper.drain()
      assert events != []

      refute Enum.any?(events, fn {_event, metadata} -> inspect(metadata) =~ "sentinel-secret" end)
    end

    test "removed grants are listed before writing", %{dir: dir} do
      project!(dir, tables())
      apply!(dir)
      {document, _version} = HasuraFixture.stored!(Repo)
      HasuraFixture.put_metadata!(Repo, grant_editor(document), 5)
      project!(dir, [clean_articles(), %{table: @users}])
      lines()

      assert %Result{status: :applied, removed_grants: removed} = apply!(dir)
      assert removed == [{"editor", "public.users", :select}]
      assert "removed editor public.users select" in lines()
      assert {_document, 6} = HasuraFixture.stored!(Repo)
    end

    test "skipped actions carry over from the baseline", %{dir: dir} do
      project!(dir, tables())
      apply!(dir)
      {document, _version} = HasuraFixture.stored!(Repo)

      actions = [%{"name" => "act", "definition" => %{"kind" => "synchronous"}}]
      custom_types = %{"scalars" => [%{"name" => "Thing"}]}

      HasuraFixture.put_metadata!(
        Repo,
        Map.merge(document, %{"actions" => actions, "custom_types" => custom_types}),
        2
      )

      File.write!(Path.join(dir, "actions.yaml"), Jason.encode!(%{actions: [%{name: "other"}]}))
      lines()

      assert %Result{status: :unchanged} = apply!(dir, skip_actions: true)

      assert {%{"actions" => ^actions, "custom_types" => ^custom_types} = kept, 2} =
               HasuraFixture.stored!(Repo)

      refute is_map_key(kept, "__skipped_actions")
      assert "actions and custom_types kept from the stored metadata" in lines()
    end

    test "skipped actions stay when the directory has no actions files", %{dir: dir} do
      project!(dir, tables())
      apply!(dir)
      {document, _version} = HasuraFixture.stored!(Repo)
      actions = [%{"name" => "act", "definition" => %{"kind" => "synchronous"}}]
      custom_types = %{"scalars" => [%{"name" => "Thing"}]}

      HasuraFixture.put_metadata!(
        Repo,
        Map.merge(document, %{"actions" => actions, "custom_types" => custom_types}),
        2
      )

      assert %Result{status: :unchanged} = apply!(dir, skip_actions: true)

      assert {%{"actions" => ^actions, "custom_types" => ^custom_types}, 2} =
               HasuraFixture.stored!(Repo)
    end

    test "skipped actions are announced even with none stored", %{dir: dir} do
      project!(dir, tables())
      File.write!(Path.join(dir, "actions.yaml"), Jason.encode!(%{actions: [%{name: "other"}]}))

      assert %Result{status: :applied} = apply!(dir, skip_actions: true)
      assert {stored, 1} = HasuraFixture.stored!(Repo)
      refute is_map_key(stored, "actions")
      assert "actions and custom_types kept from the stored metadata" in lines()
    end

    test "absent actions files remove stored actions", %{dir: dir} do
      project!(dir, tables())
      apply!(dir)
      {document, _version} = HasuraFixture.stored!(Repo)
      actions = [%{"name" => "act", "definition" => %{"kind" => "synchronous"}}]
      HasuraFixture.put_metadata!(Repo, Map.put(document, "actions", actions), 2)

      assert %Result{status: :applied} = apply!(dir)
      assert {removed, 3} = HasuraFixture.stored!(Repo)
      refute is_map_key(removed, "actions")
    end

    test "output goes only through :output", %{dir: dir} do
      project!(dir, tables())

      stdio = capture_io(fn -> capture_io(:stderr, fn -> apply!(dir) end) |> send_back() end)
      assert stdio == ""
      assert lines() != []
      assert_received {:stderr, ""}
    end

    test "error output never contains document contents", %{dir: dir} do
      stored_trigger = %{
        "name" => "audit",
        "definition" => %{},
        "webhook" => "https://secret.example/hook"
      }

      project!(dir, tables())
      apply!(dir)
      {document, _version} = HasuraFixture.stored!(Repo)
      [source] = document["sources"]
      [first | rest] = source["tables"]
      first = Map.put(first, "event_triggers", [stored_trigger])
      stored_doc = Map.put(document, "sources", [Map.put(source, "tables", [first | rest])])
      HasuraFixture.put_metadata!(Repo, stored_doc, 2)
      lines()

      assert %Result{status: :refused} = apply!(dir)
      refute Enum.join(lines(), "\n") =~ "secret.example"
    end

    test "a stored unsupported section refuses naming the stored side", %{dir: dir} do
      cron = %{
        "name" => "nightly",
        "webhook" => "https://secret.example/cron",
        "schedule" => "0 0 * * *"
      }

      stored = Map.put(HasuraFixture.metadata(tables()), "cron_triggers", [cron])
      HasuraFixture.put_metadata!(Repo, stored, 4)
      project!(dir, tables())

      assert %Result{
               status: :refused,
               error: %Normalize.Error{kind: :unsupported_section, side: :stored, path: path}
             } = apply!(dir)

      assert "cron_triggers" in path
      output = lines()
      assert List.last(output) =~ ~r/^refused: .*stored.*cron_triggers/
      refute Enum.join(output, "\n") =~ "secret.example"
      assert {^stored, 4} = HasuraFixture.stored!(Repo)
    end

    test "empty actions files apply and a second run is unchanged", %{dir: dir} do
      project!(dir, tables())

      File.write!(Path.join(dir, "actions.yaml"), """
      actions: []
      custom_types:
        enums: []
        input_objects: []
        objects: []
        scalars: []
      """)

      File.write!(Path.join(dir, "actions.graphql"), "")

      assert %Result{status: :applied, resource_version: 1} = apply!(dir)
      assert {stored, 1} = HasuraFixture.stored!(Repo)
      refute is_map_key(stored, "actions")
      assert %Result{status: :unchanged, resource_version: 1} = apply!(dir)
      assert {^stored, 1} = HasuraFixture.stored!(Repo)
    end

    test "strict with a warning and a deny refuses on the deny", %{dir: dir} do
      project!(dir, [warned_articles(), denied_users()])

      assert %Result{status: :refused, error: :denied} = apply!(dir, strict: true)
      assert List.last(lines()) == "refused: 1 denied"

      assert %Result{status: :refused, error: :warnings} =
               apply!(dir, strict: true, allow_denied: true)

      assert List.last(lines()) == "refused: 1 warnings"
      assert [] = HasuraFixture.rows!(Repo, "SELECT 1 FROM hdb_catalog.hdb_metadata")
    end

    test "a strict dry run previews the changes, then refuses on warnings", %{dir: dir} do
      project!(dir, [warned_articles()])

      assert %Result{status: :refused, error: :warnings, changed: %{tables: ["public.articles"]}} =
               apply!(dir, dry_run: true, strict: true)

      output = lines()
      assert "changed table public.articles" in output
      assert List.last(output) == "refused: 1 warnings"
    end

    test "a dry run of a directory with a missing include prints only the refusal", %{dir: dir} do
      project!(dir, tables())

      File.write!(
        Path.join([dir, "databases", "databases.yaml"]),
        """
        - name: default
          kind: postgres
          configuration:
            connection_info:
              database_url:
                from_env: PG_URL
          tables: "!include default/tables/missing.yaml"
        """
      )

      assert %Result{status: :refused, error: %{kind: kind}} = apply!(dir, dry_run: true)
      assert kind != nil
      assert [line] = lines()
      assert line =~ ~r/^refused: /
    end

    test "a dry run on an empty database creates no catalog", %{dir: dir} do
      HasuraFixture.drop_catalog!(Repo)
      on_exit(fn -> HasuraFixture.reset_catalog!(Repo) end)
      project!(dir, tables())

      assert %Result{status: :dry_run, resource_version: 1} = apply!(dir, dry_run: true)
      assert [[nil]] = HasuraFixture.rows!(Repo, "SELECT to_regnamespace('hdb_catalog')::text")
    end

    test "a dry run over a stored row writes nothing", %{dir: dir} do
      stored = HasuraFixture.metadata([clean_articles()])
      HasuraFixture.put_metadata!(Repo, stored, 7)
      project!(dir, tables())

      assert %Result{status: :dry_run, resource_version: 8} = apply!(dir, dry_run: true)
      assert List.last(lines()) == "dry run: 1 tables changed"
      assert {^stored, 7} = HasuraFixture.stored!(Repo)
    end

    test "an applied run prints the changed and widened lines", %{dir: dir} do
      HasuraFixture.put_metadata!(Repo, HasuraFixture.metadata([clean_articles()]), 2)
      project!(dir, tables())

      assert %Result{status: :applied, widened: [{"editor", "public.users", :select, :new_grant}]} =
               apply!(dir)

      output = lines()
      assert "changed section sources" in output
      assert "changed table public.users" in output
      assert "widened editor public.users select new grant" in output
      assert List.last(output) == "applied resource_version 3"
    end

    test "other sources with tables are refused unless allowed", %{dir: dir} do
      other = %{
        "name" => "other",
        "kind" => "postgres",
        "tables" => [%{table: @users}],
        "configuration" => %{
          "connection_info" => %{"database_url" => %{"from_env" => "OTHER_URL"}}
        }
      }

      HasuraFixture.write_project!(dir, HasuraFixture.metadata(tables(), sources: [other]))

      assert %Result{status: :refused, error: :unvalidated_sources} = apply!(dir)
      assert lines() == ["refused: 2 sources; only default can be validated"]
      assert [] = HasuraFixture.rows!(Repo, "SELECT 1 FROM hdb_catalog.hdb_metadata")

      assert %Result{status: :applied} = apply!(dir, allow_unvalidated_sources: true)
      assert "unvalidated source other" in lines()
      assert {%{"sources" => [_default, %{"name" => "other"}]}, 1} = HasuraFixture.stored!(Repo)
    end
  end

  describe "apply_document/2" do
    test "applies a document read from a directory", %{dir: dir} do
      project!(dir, tables())
      {:ok, candidate} = Project.read(dir)

      assert %Result{status: :applied, resource_version: 1} =
               Apply.apply_document(candidate,
                 repo: Repo,
                 data_repo: Repo,
                 output: fn _line -> :ok end
               )
    end
  end

  describe "concurrent writers" do
    test "one applies and the other gets a version conflict", %{dir: dir} do
      project!(dir, tables())
      parent = self()

      barrier = fn ->
        send(parent, {:ready, self()})

        receive do
          :go -> :ok
        end
      end

      tasks =
        for _ <- 1..2 do
          Task.async(fn ->
            Apply.run(dir,
              repo: Repo,
              data_repo: Repo,
              output: fn _line -> :ok end,
              before_write: barrier
            )
          end)
        end

      writers =
        for _ <- 1..2 do
          assert_receive {:ready, pid}, 5_000
          pid
        end

      Enum.each(writers, &send(&1, :go))

      results = Task.await_many(tasks, 10_000)

      assert %Result{resource_version: 1} = Enum.find(results, &(&1.status == :applied))

      assert %Result{
               error: %Error{kind: :version_conflict, expected: :absent, actual: 1} = error
             } = Enum.find(results, &(&1.status == :failed))

      assert Exception.message(error) ==
               "hdb_metadata changed since it was read (expected resource_version :absent, found 1)"

      assert {_document, 1} = HasuraFixture.stored!(Repo)
    end
  end

  describe "Mix independence" do
    test "no Hasura module imports a Mix module" do
      modules =
        for module <- Application.spec(:authzura, :modules),
            name = Atom.to_string(module),
            String.starts_with?(name, "Elixir.Authzura.Sources.Hasura") or
              name == "Elixir.Authzura.DiagnosticFormat",
            do: module

      assert Authzura.DiagnosticFormat in modules

      for module <- modules do
        # Not `:code.which/1`: it has no file for a module compiled for coverage.
        beam = Application.app_dir(:authzura, "ebin/#{module}.beam")

        {:ok, {^module, [imports: imports]}} =
          beam |> String.to_charlist() |> :beam_lib.chunks([:imports])

        mix =
          for {imported, _f, _a} <- imports,
              String.starts_with?("#{imported}", "Elixir.Mix"),
              do: imported

        assert mix == [], "#{inspect(module)} imports #{inspect(mix)}"
      end
    end
  end

  defp send_back(stderr) do
    send(self(), {:stderr, stderr})
    ""
  end

  # The stored document with `editor` granted select on `public.users`.
  defp grant_editor(document) do
    grant = %{"role" => "editor", "permission" => %{"columns" => ["id"], "filter" => %{}}}

    update_in(document, ["sources", Access.at(0), "tables"], fn tables ->
      Enum.map(tables, fn
        %{"table" => %{"name" => "users"}} = table ->
          Map.update(table, "select_permissions", [grant], &[grant | &1])

        table ->
          table
      end)
    end)
  end
end
