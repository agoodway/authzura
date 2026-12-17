defmodule Authzura.Sources.Hasura.ProjectTest do
  use ExUnit.Case, async: true

  import Authzura.HasuraFixture, only: [put_file!: 3]

  alias Authzura.HasuraFixture
  alias Authzura.Sources.Hasura.Project
  alias Authzura.Sources.Hasura.Project.Error
  alias Authzura.Sources.Hasura.Project.Include.Reader

  @fixtures Path.expand("../../../fixtures/hasura_cli", __DIR__)

  @cases for dir <- Path.wildcard(Path.join(@fixtures, "*/*")),
             File.exists?(Path.join(dir, "want.golden.json")),
             object = dir |> Path.dirname() |> Path.basename(),
             object not in ["sources"],
             do: {object, Path.basename(dir), dir}

  defp golden(dir), do: dir |> Path.join("want.golden.json") |> HasuraFixture.read_json!()

  describe "ported CLI fixtures" do
    test "sources t1: include layout, both !include forms, directory names with spaces" do
      dir = Path.join(@fixtures, "sources/t1")
      assert {:ok, doc} = Project.read(Path.join(dir, "metadata"))
      assert doc == golden(dir)
    end

    for {object, case_name, dir} <- @cases do
      test "#{object} #{case_name}" do
        dir = unquote(dir)
        assert {:ok, doc} = Project.read(Path.join(dir, "metadata"))
        assert doc == golden(dir)
      end
    end

    test "projectv3 without actions matches the CLI's merged document" do
      dir = Path.join(@fixtures, "projectv3")
      assert {:ok, doc} = Project.read(Path.join(dir, "metadata"))
      assert doc == golden(dir)
    end
  end

  describe "empty and absent files" do
    @describetag :tmp_dir

    test "missing file means absent key", %{tmp_dir: dir} do
      put_file!(dir, "version.yaml", "version: 3\n")
      assert Project.read(dir) == {:ok, %{"version" => 3}}
    end

    test "empty rest_endpoints list drops the key", %{tmp_dir: dir} do
      put_file!(dir, "rest_endpoints.yaml", "[]\n")
      assert Project.read(dir) == {:ok, %{}}
    end

    test "empty metrics_config map drops the key", %{tmp_dir: dir} do
      put_file!(dir, "metrics_config.yaml", "{}\n")
      assert Project.read(dir) == {:ok, %{}}
    end

    test "0-byte allow_list.yaml is an error", %{tmp_dir: dir} do
      file = put_file!(dir, "allow_list.yaml", "")
      assert {:error, %Error{kind: :empty_allowlist, file: ^file}} = Project.read(dir)
    end

    test "0-byte cron_triggers.yaml reads as []", %{tmp_dir: dir} do
      put_file!(dir, "cron_triggers.yaml", "")
      assert Project.read(dir) == {:ok, %{"cron_triggers" => []}}
    end

    test "comment-only inherited_roles.yaml reads as []", %{tmp_dir: dir} do
      put_file!(dir, "inherited_roles.yaml", "# no inherited roles\n")
      assert Project.read(dir) == {:ok, %{"inherited_roles" => []}}
    end

    test "comment-only included tables.yaml reads like a blank one", %{tmp_dir: dir} do
      put_file!(dir, "databases/databases.yaml", source_yaml(~s(!include "tables.yaml")))
      put_file!(dir, "databases/tables.yaml", "")
      blank = Project.read(dir)
      put_file!(dir, "databases/tables.yaml", "# tables live elsewhere\n")
      assert {:ok, %{"sources" => [%{"tables" => nil}]}} = blank
      assert Project.read(dir) == blank
    end

    test "comment-only allow_list.yaml is an error", %{tmp_dir: dir} do
      file = put_file!(dir, "allow_list.yaml", "# nothing allowed yet\n")
      assert {:error, %Error{kind: :empty_allowlist, file: ^file}} = Project.read(dir)
    end

    test "several YAML documents read the first", %{tmp_dir: dir} do
      put_file!(dir, "network.yaml", "a: 1\n---\nb: 2\n")
      assert Project.read(dir) == {:ok, %{"network" => %{"a" => 1}}}
    end

    test "a trailing document marker keeps the content", %{tmp_dir: dir} do
      put_file!(dir, "network.yaml", "a: 1\n---\n")
      assert Project.read(dir) == {:ok, %{"network" => %{"a" => 1}}}
    end

    test "invalid YAML is a parse error that never echoes file contents", %{tmp_dir: dir} do
      file = put_file!(dir, "version.yaml", "secret: [unclosed\n")
      assert {:error, %Error{kind: :parse, file: ^file} = error} = Project.read(dir)
      refute Exception.message(error) =~ "secret"
    end
  end

  describe "!include" do
    @describetag :tmp_dir

    defp source_yaml(tables), do: "- name: default\n  kind: postgres\n  tables: #{tables}\n"

    test "missing include names both files", %{tmp_dir: dir} do
      includer = put_file!(dir, "databases/databases.yaml", source_yaml(~s("!include nope.yaml")))
      missing = Path.join(dir, "databases/nope.yaml")

      assert {:error, %Error{kind: :missing_include, file: ^includer, detail: ^missing}} =
               Project.read(dir)
    end

    test "include cycle is an error", %{tmp_dir: dir} do
      put_file!(dir, "databases/databases.yaml", source_yaml(~s("!include a.yaml")))
      put_file!(dir, "databases/a.yaml", "- !include \"b.yaml\"\n")
      put_file!(dir, "databases/b.yaml", "- !include \"a.yaml\"\n")
      assert {:error, %Error{kind: :include_cycle}} = Project.read(dir)
    end

    test "non-.yaml include inlines raw text", %{tmp_dir: dir} do
      put_file!(dir, "databases/databases.yaml", source_yaml(~s(["!include q.sql"])))
      put_file!(dir, "databases/q.sql", "select 1;\n")
      assert {:ok, %{"sources" => [%{"tables" => ["select 1;\n"]}]}} = Project.read(dir)
    end

    test "nested includes resolve against the included file's directory", %{tmp_dir: dir} do
      put_file!(dir, "databases/databases.yaml", source_yaml(~s(!include "t/tables.yaml")))
      put_file!(dir, "databases/t/tables.yaml", "- !include \"one.yaml\"\n")
      put_file!(dir, "databases/t/one.yaml", "table: {name: one, schema: public}\n")

      assert {:ok, %{"sources" => [%{"tables" => [%{"table" => %{"name" => "one"}}]}]}} =
               Project.read(dir)
    end

    test "includes resolve only under tables and functions", %{tmp_dir: dir} do
      put_file!(
        dir,
        "databases/databases.yaml",
        "- name: default\n  kind: postgres\n  configuration:\n    note: \"!include x.yaml\"\n  tables: []\n"
      )

      assert {:ok, %{"sources" => [%{"configuration" => %{"note" => "!include x.yaml"}}]}} =
               Project.read(dir)
    end
  end

  describe "actions" do
    @describetag :tmp_dir

    test "actions files refuse without skip_actions", %{tmp_dir: dir} do
      file = put_file!(dir, "actions.graphql", "type Query { a: Int }\n")
      assert {:error, %Error{kind: :actions_present, file: ^file}} = Project.read(dir)
    end

    test "the error names each defined section", %{tmp_dir: dir} do
      put_file!(dir, "actions.yaml", "actions:\n  - name: a\ncustom_types:\n  enums: []\n")
      assert {:error, %Error{kind: :actions_present, sections: ["actions"]}} = Project.read(dir)

      put_file!(dir, "actions.yaml", "actions: []\ncustom_types:\n  enums:\n    - name: C\n")

      assert {:error, %Error{kind: :actions_present, sections: ["custom_types"]} = error} =
               Project.read(dir)

      refute Exception.message(error) =~ "name: C"
      assert Exception.message(error) =~ "custom_types"

      put_file!(
        dir,
        "actions.yaml",
        "actions:\n  - name: a\ncustom_types:\n  enums:\n    - name: C\n"
      )

      assert {:error, %Error{kind: :actions_present, sections: ["actions", "custom_types"]}} =
               Project.read(dir)
    end

    test "an actions graphql file is the actions section", %{tmp_dir: dir} do
      put_file!(dir, "actions.graphql", "type Query { a: Int }\n")
      assert {:error, %Error{kind: :actions_present, sections: ["actions"]}} = Project.read(dir)
    end

    test "skip_actions marks the document", %{tmp_dir: dir} do
      put_file!(dir, "actions.yaml", "actions:\n  - name: a\ncustom_types: {}\n")
      put_file!(dir, "version.yaml", "version: 3\n")

      assert Project.read(dir, skip_actions: true) ==
               {:ok, %{"version" => 3, "__skipped_actions" => true}}
    end

    test "empty actions files are neither refused nor marked without skip_actions", %{
      tmp_dir: dir
    } do
      put_file!(dir, "actions.yaml", "actions: []\ncustom_types:\n  enums: []\n")
      put_file!(dir, "actions.graphql", "")
      assert Project.read(dir) == {:ok, %{}}
      assert Project.read(dir, skip_actions: true) == {:ok, %{"__skipped_actions" => true}}
    end

    test "skip_actions marks the document when the directory has no actions files", %{
      tmp_dir: dir
    } do
      assert Project.read(dir, skip_actions: true) == {:ok, %{"__skipped_actions" => true}}
    end
  end

  describe "Error.message/1" do
    test "yaml_unavailable names the dependency to add" do
      error = %Error{kind: :yaml_unavailable, file: nil, detail: nil}

      assert Exception.message(error) ==
               ~s(Authzura's Hasura metadata reader needs {:yaml_elixir, "~> 2.12"} in your deps)
    end
  end

  describe "tag parsing" do
    @describetag :tmp_dir

    test "a block scalar containing !include stays byte-identical", %{tmp_dir: dir} do
      put_file!(
        dir,
        "databases/databases.yaml",
        "- name: default\n  kind: postgres\n  configuration:\n    note: |\n      !include foo\n      b\n  tables: []\n"
      )

      assert {:ok, %{"sources" => [%{"configuration" => %{"note" => "!include foo\nb\n"}}]}} =
               Project.read(dir)
    end

    test "tag form with a space-containing path", %{tmp_dir: dir} do
      put_file!(dir, "databases/databases.yaml", source_yaml(~s(!include "my dir/tables.yaml")))
      put_file!(dir, "databases/my dir/tables.yaml", "- table: {name: one, schema: public}\n")

      assert {:ok, %{"sources" => [%{"tables" => [%{"table" => %{"name" => "one"}}]}]}} =
               Project.read(dir)
    end

    test "tag form as a list item inside tables.yaml", %{tmp_dir: dir} do
      put_file!(dir, "databases/databases.yaml", source_yaml(~s(!include "t/tables.yaml")))

      put_file!(
        dir,
        "databases/t/tables.yaml",
        "- !include \"x.yaml\"\n- !include \"y.yaml\"  # c\n"
      )

      put_file!(dir, "databases/t/x.yaml", "table: {name: x, schema: public}\n")
      put_file!(dir, "databases/t/y.yaml", "table: {name: y, schema: public}\n")

      assert {:ok,
              %{
                "sources" => [
                  %{"tables" => [%{"table" => %{"name" => "x"}}, %{"table" => %{"name" => "y"}}]}
                ]
              }} =
               Project.read(dir)
    end

    test "a self-include is a cycle", %{tmp_dir: dir} do
      put_file!(dir, "databases/databases.yaml", source_yaml(~s(!include "t.yaml")))
      put_file!(dir, "databases/t.yaml", "- !include \"t.yaml\"\n")
      assert {:error, %Error{kind: :include_cycle}} = Project.read(dir)
    end

    test "a string starting with !include but no space is data", %{tmp_dir: dir} do
      put_file!(dir, "databases/databases.yaml", source_yaml(~s(["!includeFoo"])))
      assert {:ok, %{"sources" => [%{"tables" => ["!includeFoo"]}]}} = Project.read(dir)
    end
  end

  describe "blank allow_list.yaml" do
    @describetag :tmp_dir

    test "whitespace-only is an error", %{tmp_dir: dir} do
      file = put_file!(dir, "allow_list.yaml", "\n")
      assert {:error, %Error{kind: :empty_allowlist, file: ^file}} = Project.read(dir)
    end
  end

  describe "anchors and aliases in an included tables file" do
    @describetag :tmp_dir

    defp read_tables(dir, tables_yaml) do
      put_file!(dir, "databases/databases.yaml", source_yaml(~s(!include "tables.yaml")))
      put_file!(dir, "databases/tables.yaml", tables_yaml)
      assert {:ok, %{"sources" => [%{"tables" => tables}]}} = Project.read(dir)
      {tables, plain_value(tables_yaml)}
    end

    # Plain YamlElixir's reading, or its error where yamerl's defect breaks it.
    defp plain_value(yaml) do
      case YamlElixir.read_from_string(yaml) do
        {:ok, value} -> value
        {:error, error} -> error
      end
    end

    defp assert_anchor_refused(dir, tables_yaml) do
      put_file!(dir, "databases/databases.yaml", source_yaml(~s(!include "tables.yaml")))
      file = put_file!(dir, "databases/tables.yaml", tables_yaml)

      assert {:error,
              %Error{kind: :parse, file: ^file, detail: "anchor placement not supported"} =
                error} = Project.read(dir)

      refute Exception.message(error) =~ "configuration"
    end

    defp yamerl_tokens(text) do
      {:ok, _apps} = Application.ensure_all_started(:yamerl)
      :yamerl_parser.string(text, token_fun: &collect_token/1)
      collected_tokens([])
    end

    defp collect_token(token) do
      send(self(), {:yamerl_token, token})
      {:ok, &collect_token/1}
    end

    defp collected_tokens(acc) do
      receive do
        {:yamerl_token, token} -> collected_tokens([token | acc])
      after
        0 -> Enum.reverse(acc)
      end
    end

    defp configurations(first, second),
      do:
        "- table: {name: t, schema: public}\n  configuration: #{first}\n- table: {name: u, schema: public}\n  configuration: #{second}\n"

    defp configuration_values(tables), do: Enum.map(tables, & &1["configuration"])

    defp permission_columns(tables),
      do:
        for(
          %{"select_permissions" => perms} <- tables,
          perm <- perms,
          do: perm["permission"]["columns"]
        )

    defp perms(columns_a, columns_b) do
      """
      - table: {name: t, schema: public}
        select_permissions:
          - role: a
            permission:
              columns: #{columns_a}
          - role: b
            permission:
              columns: #{columns_b}
      """
    end

    test "flow-sequence anchor and alias keep the whole list", %{tmp_dir: dir} do
      {tables, _plain} = read_tables(dir, perms("&all [id, name]", "*all"))
      assert permission_columns(tables) == [["id", "name"], ["id", "name"]]
    end

    test "flow-mapping anchor and alias keep the whole mapping", %{tmp_dir: dir} do
      yaml =
        "- table: {name: t, schema: public}\n  configuration: &c {a: 1, b: 2}\n- table: {name: u, schema: public}\n  configuration: *c\n"

      {tables, _plain} = read_tables(dir, yaml)

      assert Enum.map(tables, & &1["configuration"]) == [
               %{"a" => 1, "b" => 2},
               %{"a" => 1, "b" => 2}
             ]
    end

    test "an anchor inside a flow sequence still names its element", %{tmp_dir: dir} do
      {tables, _plain} = read_tables(dir, perms("[&first id, name]", "[*first]"))
      assert permission_columns(tables) == [["id", "name"], ["id"]]
    end

    test "block-sequence anchor and alias match plain YamlElixir", %{tmp_dir: dir} do
      yaml = perms("&all\n                - id\n                - name", "*all")
      {tables, plain} = read_tables(dir, yaml)
      assert tables == plain
      assert permission_columns(tables) == [["id", "name"], ["id", "name"]]
    end

    test "flat flow anchor on columns keeps the full list (the shape real metadata uses)",
         %{tmp_dir: dir} do
      {tables, plain} = read_tables(dir, perms("&c [id, name]", "*c"))
      assert permission_columns(tables) == [["id", "name"], ["id", "name"]]

      # Plain yamerl 0.10.0 attaches this anchor to the first element. If this
      # assertion fails, yamerl changed: re-check the notes in Include.Reader.
      assert permission_columns(plain) == [["id", "name"], "id"]
    end

    test "nested flow anchor and alias keep the whole outer list", %{tmp_dir: dir} do
      {tables, _plain} = read_tables(dir, perms("&o [[x], z]", "*o"))
      assert permission_columns(tables) == [[["x"], "z"], [["x"], "z"]]
    end

    test "an anchor on an inner flow list names the inner list", %{tmp_dir: dir} do
      {tables, _plain} = read_tables(dir, perms("[&e [x], y]", "*e"))
      assert permission_columns(tables) == [[["x"], "y"], ["x"]]
    end

    test "nested flow-mapping anchor and alias keep the whole mapping", %{tmp_dir: dir} do
      {tables, _plain} = read_tables(dir, configurations("&o {k: [x], m: {n: 1}}", "*o"))
      value = %{"k" => ["x"], "m" => %{"n" => 1}}
      assert configuration_values(tables) == [value, value]
    end

    test "empty flow sequence anchor and alias", %{tmp_dir: dir} do
      {tables, _plain} = read_tables(dir, perms("&e []", "*e"))
      assert permission_columns(tables) == [[], []]
    end

    test "empty flow mapping anchor and alias", %{tmp_dir: dir} do
      {tables, _plain} = read_tables(dir, configurations("&m {}", "*m"))
      assert configuration_values(tables) == [%{}, %{}]
    end

    test "an aliased anchor that yamerl never delivers is refused", %{tmp_dir: dir} do
      assert_anchor_refused(
        dir,
        "- table: {name: t, schema: public}\n  configuration: [&a [], *a]\n"
      )
    end

    test "an anchor on an empty node is refused", %{tmp_dir: dir} do
      assert_anchor_refused(
        dir,
        "- table: {name: t, schema: public}\n  configuration: &n\n  comment: *n\n"
      )
    end

    test "yamerl delivers the token shapes the anchor rewrite matches" do
      tokens = yamerl_tokens("a: &c [id]\n")

      assert [
               {:yamerl_collection_start, 1, 7, _tag, :flow, :sequence},
               {:yamerl_sequence_entry, 1, 8},
               {:yamerl_anchor, 1, 4, ~c"c"},
               {:yamerl_scalar, 1, 8, _scalar_tag, :flow, :plain, ~c"id"} | _
             ] =
               Enum.drop_while(
                 tokens,
                 &(not match?({:yamerl_collection_start, _, _, _, :flow, _}, &1))
               ),
             "yamerl token shapes or order changed: re-check Include.Reader"
    end

    test "mapping anchor and alias match plain YamlElixir", %{tmp_dir: dir} do
      yaml =
        "- table: {name: t, schema: public}\n  configuration: &c\n    a: 1\n    b: 2\n- table: {name: u, schema: public}\n  configuration: *c\n"

      {tables, plain} = read_tables(dir, yaml)
      assert tables == plain
    end
  end

  describe "merge keys" do
    @describetag :tmp_dir

    @merge_detail "merge keys (<<) are not supported"

    test "a merge key in an included tables file is refused", %{tmp_dir: dir} do
      put_file!(dir, "databases/databases.yaml", source_yaml(~s(!include "tables.yaml")))

      file =
        put_file!(
          dir,
          "databases/tables.yaml",
          "- table: &t {name: a, schema: public}\n- table:\n    <<: *t\n"
        )

      assert {:error, %Error{kind: :parse, file: ^file, detail: @merge_detail} = error} =
               Project.read(dir)

      assert Exception.message(error) =~ "merge keys"
    end

    test "an anchored merge key in an included tables file is refused", %{tmp_dir: dir} do
      put_file!(dir, "databases/databases.yaml", source_yaml(~s(!include "tables.yaml")))

      file =
        put_file!(
          dir,
          "databases/tables.yaml",
          "- table: &t {name: a, schema: public}\n- table:\n    &z <<: *t\n"
        )

      assert {:error, %Error{kind: :parse, file: ^file, detail: @merge_detail}} =
               Project.read(dir)
    end

    test "a merge key in a top-level object file is refused", %{tmp_dir: dir} do
      file = put_file!(dir, "network.yaml", "base: &b {x: 1}\ntls:\n  <<: *b\n")

      assert {:error, %Error{kind: :parse, file: ^file, detail: @merge_detail}} =
               Project.read(dir)
    end

    test "a flow-mapping merge key is refused", %{tmp_dir: dir} do
      file = put_file!(dir, "network.yaml", "a: &b {x: 1}\nc: {<<: *b}\n")

      assert {:error, %Error{kind: :parse, file: ^file, detail: @merge_detail}} =
               Project.read(dir)
    end

    test "a << value is data", %{tmp_dir: dir} do
      put_file!(dir, "network.yaml", "k: <<\nj: [<<]\n")
      assert {:ok, %{"network" => %{"k" => "<<", "j" => ["<<"]}}} = Project.read(dir)
    end

    for {label, yaml} <- [
          {"double-quoted <<", "\"<<\": 1\n"},
          {"single-quoted <<", "'<<': 2\n"},
          {"plain <<x", "<<x: 1\n"},
          {"quoted << in a permission filter", "filter: {\"<<\": 1}\n"}
        ] do
      test "a key starting with << is refused: #{label}", %{tmp_dir: dir} do
        file = put_file!(dir, "network.yaml", unquote(yaml))

        assert {:error,
                %Error{
                  kind: :parse,
                  file: ^file,
                  detail: "keys starting with << are not supported"
                }} =
                 Project.read(dir)
      end
    end
  end

  describe "!include on a collection" do
    @describetag :tmp_dir

    for {label, tables} <- [
          {"flow sequence", ~s(!include [a.yaml])},
          {"flow mapping", ~s(!include {a: b})},
          {"block sequence", "!include\n    - a.yaml"}
        ] do
      test "is a parse error: #{label}", %{tmp_dir: dir} do
        file = put_file!(dir, "databases/databases.yaml", source_yaml(unquote(tables)))

        assert {:error, %Error{kind: :parse, file: ^file, detail: "!include must tag a scalar"}} =
                 Project.read(dir)
      end
    end
  end

  describe "unreadable files" do
    @describetag :tmp_dir

    for name <- ["actions.graphql", "actions.yaml"] do
      test "an unreadable #{name} is an error, with or without skip_actions", %{tmp_dir: dir} do
        file = put_file!(dir, unquote(name), "type Query { a: Int }\n")
        File.chmod!(file, 0o000)
        on_exit(fn -> File.chmod(file, 0o644) end)

        # A superuser reads the file anyway; there is nothing to test then.
        if match?({:error, _}, File.read(file)) do
          for opts <- [[], [skip_actions: true]] do
            assert {:error, %Error{kind: :parse, file: ^file, detail: "cannot read file"}} =
                     Project.read(dir, opts)
          end
        end
      end
    end

    test "a malformed later document refuses the file", %{tmp_dir: dir} do
      file = put_file!(dir, "network.yaml", "a: 1\n---\nb: [unclosed\n")
      assert {:error, %Error{kind: :parse, file: ^file}} = Project.read(dir)
    end
  end

  describe "include stack" do
    @describetag :tmp_dir

    test "a databases.yaml that includes itself is a cycle", %{tmp_dir: dir} do
      file =
        put_file!(dir, "databases/databases.yaml", source_yaml(~s(!include "databases.yaml")))

      expanded = Path.expand(file)
      assert {:error, %Error{kind: :include_cycle, detail: ^expanded}} = Project.read(dir)
    end
  end

  describe "yamerl version" do
    test "only 0.10.x is accepted" do
      for vsn <- ["0.10.0", "0.10.3"], do: assert(Reader.check_yamerl_vsn(vsn) == :ok)

      for vsn <- ["0.9.0", "0.11.0"],
          do: assert(Reader.check_yamerl_vsn(vsn) == {:error, {:unsupported_yamerl, vsn}})
    end
  end

  describe "include confinement" do
    @describetag :tmp_dir

    setup %{tmp_dir: dir} do
      root = Path.join(dir, "meta")
      secret = put_file!(dir, "secret.env", "TOKEN=hunter2\n")
      %{root: root, secret: secret}
    end

    defp comment_include(root, relative) do
      put_file!(
        root,
        "databases/databases.yaml",
        source_yaml(~s([{table: {name: t, schema: public}, comment: "!include #{relative}"}]))
      )
    end

    defp assert_outside(root, relative) do
      includer = Path.join(root, "databases/databases.yaml")

      assert {:error,
              %Error{kind: :include_outside_root, file: ^includer, detail: ^relative} = error} =
               Project.read(root)

      refute Exception.message(error) =~ "hunter2"
    end

    test "a ../ path out of the directory is refused", %{root: root} do
      comment_include(root, "../../secret.env")
      assert_outside(root, "../../secret.env")
    end

    test "an absolute path is refused", %{root: root, secret: secret} do
      comment_include(root, secret)
      assert_outside(root, secret)
    end

    test "a symlink pointing outside the directory is refused", %{root: root, secret: secret} do
      comment_include(root, "link.env")
      File.ln_s!(secret, Path.join(root, "databases/link.env"))
      assert_outside(root, "link.env")
    end

    test "a symlink pointing inside the directory is followed", %{root: root} do
      comment_include(root, "link.sql")
      put_file!(root, "shared/q.sql", "select 1;\n")
      File.ln_s!("../shared/q.sql", Path.join(root, "databases/link.sql"))

      assert {:ok, %{"sources" => [%{"tables" => [%{"comment" => "select 1;\n"}]}]}} =
               Project.read(root)
    end

    test "a FIFO is not read", %{root: root} do
      if mkfifo = System.find_executable("mkfifo") do
        comment_include(root, "pipe.sql")
        pipe = Path.join(root, "databases/pipe.sql")
        {_, 0} = System.cmd(mkfifo, [pipe])

        assert {:error, %Error{kind: :parse, file: ^pipe, detail: "not a regular file"}} =
                 Project.read(root)
      end
    end

    test "a file over the size limit is refused before it is read", %{root: root} do
      comment_include(root, "big.sql")
      big = put_file!(root, "databases/big.sql", String.duplicate("x", 4096))

      assert {:error, %Error{kind: :file_too_large, file: ^big}} =
               Project.read(root, limits: [file_bytes: 1024])
    end
  end

  describe "expansion limits" do
    @describetag :tmp_dir

    # Each level is a sequence of ten aliases of the level before it.
    defp alias_bomb(levels) do
      first = "l0: &l0\n" <> String.duplicate("  - xxxxxxxxxx\n", 10)

      Enum.reduce(1..levels, first, fn n, acc ->
        acc <> "l#{n}: &l#{n}\n" <> String.duplicate("  - *l#{n - 1}\n", 10)
      end)
    end

    test "an alias bomb is refused quickly", %{tmp_dir: dir} do
      file = put_file!(dir, "network.yaml", alias_bomb(5))
      {micros, result} = :timer.tc(fn -> Project.read(dir) end)

      assert {:error,
              %Error{
                kind: :parse,
                file: ^file,
                detail: "document too large after expanding aliases"
              }} =
               result

      assert micros < 2_000_000
    end

    # l0.yaml includes l1.yaml twice, l1.yaml includes l2.yaml twice, and so on.
    defp diamond!(root, levels) do
      put_file!(root, "databases/databases.yaml", source_yaml(~s(!include "l0.yaml")))

      for n <- 0..(levels - 1) do
        put_file!(
          root,
          "databases/l#{n}.yaml",
          "- !include l#{n + 1}.yaml\n- !include l#{n + 1}.yaml\n"
        )
      end

      put_file!(root, "databases/l#{levels}.yaml", "x\n")

      root
      |> Path.join("**/*.yaml")
      |> Path.wildcard()
      |> Enum.map(&File.stat!(&1).size)
      |> Enum.sum()
    end

    test "a diamond include chain reads each file once", %{tmp_dir: dir} do
      bytes = diamond!(dir, 12)

      # One reference resolves l0.yaml, then two per level; each file's bytes count once.
      assert {:ok, %{"sources" => [%{"tables" => [_, _]}]}} =
               Project.read(dir, limits: [includes: 1 + 2 * 12, total_bytes: bytes])
    end

    test "a diamond include chain past the node limit is refused", %{tmp_dir: dir} do
      diamond!(dir, 24)

      assert {:error, %Error{kind: :parse, detail: "document too large after expanding aliases"}} =
               Project.read(dir)
    end
  end
end
