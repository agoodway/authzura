defmodule Authzura.DataLayerTest do
  use ExUnit.Case, async: true

  # Each group of stored tables has one data layer; every other module calls
  # its functions. This is a guard against the spellings the code uses and
  # the obvious variants, not a proof: a statement built some other way is
  # caught in review. Docs and comments are not code, so they are dropped
  # before the scan.
  @lib Path.expand("../../lib", __DIR__)

  @data_layers [
    "authzura/sources/hasura/catalog.ex",
    "authzura/sources/hasura/catalog/",
    "authzura/native/policy.ex",
    "authzura/native/policy/",
    "authzura/native/user_roles.ex",
    "authzura/native/audit.ex",
    "authzura/native/schema/",
    "authzura/adapters/postgres.ex",
    "authzura/adapters/postgres/"
  ]

  # Transaction control that cannot be separated from its caller. Exempt from
  # the raw query rules only; the stored-table rules still apply.
  @transaction_control [
    "authzura/executor.ex",
    "authzura/source.ex"
  ]

  @doc_attributes [:moduledoc, :doc, :typedoc, :shortdoc]

  @tables ~w(roles permissions user_roles policy_versions tracked_tables tracked_functions
             relationships function_permissions audit_events)
  @table_alternatives Enum.join(@tables, "|")

  @stored_table_rules %{
    "hdb_catalog SQL" => ~r/hdb_catalog\./,
    "hdb_ table name" =>
      ~r/"hdb_(version|metadata|action_log|cron_\w+|scheduled_\w+|schema_\w+)"/,
    "interpolated prefix" => ~r/\#\{[^}]*\}\.(#{@table_alternatives})\b/,
    "prefix: option" => ~r/prefix: "hdb_catalog"/,
    "Ecto source" => ~r/\bin "(#{@table_alternatives}|hdb_\w+)"/
  }

  @raw_query_rules %{
    "raw query call" =>
      ~r/\b(repo|data_repo|Repo|SQL|Policy|Postgrex)(\(\))?\.(query|query!|query_many|query_many!)\(/,
    "SQL statement literal" => ~r/"\s*(SELECT|INSERT INTO|DELETE FROM|WITH)\s/
  }

  @must_match [
    {"hdb_catalog SQL", ~S|"SELECT 1 FROM hdb_catalog.hdb_metadata"|},
    {"hdb_ table name", ~S|from(v in "hdb_version", select: v.version)|},
    {"interpolated prefix", ~S|"SELECT 1 FROM #{cfg.prefix}.roles"|},
    {"interpolated prefix", ~S|"DELETE FROM #{p}.audit_events"|},
    {"interpolated prefix", ~S|"x #{schema}.user_roles u"|},
    {"prefix: option", ~S|from(v in "hdb_version", prefix: "hdb_catalog")|},
    {"Ecto source", ~S|from(r in "roles", prefix: cfg.prefix)|},
    {"Ecto source", ~S|join(q, :inner, [a], b in "hdb_cron_events")|},
    {"Ecto source", ~S|from(p in "permissions", select: p.id)|},
    {"raw query call", ~S|repo.query("SELECT 1")|},
    {"raw query call", ~S|data_repo.query!(sql, [])|},
    {"raw query call", ~S|repo().query(sql)|},
    {"raw query call", ~S|Repo.query_many(sql)|},
    {"raw query call", ~S|Postgrex.query(conn, sql, [])|},
    {"raw query call", ~S|Ecto.Adapters.SQL.query!(repo, sql, [])|},
    {"raw query call", ~S|Authzura.Native.Policy.query!(cfg, sql)|},
    {"SQL statement literal", ~S|"SELECT 1"|},
    {"SQL statement literal", ~S|"INSERT INTO t VALUES (1)"|}
  ]

  @must_not_match [
    {"hdb_catalog SQL", ~S|"the repo holding hdb_catalog"|},
    {"interpolated prefix", ~S|"#{schema}.public_table"|},
    {"interpolated prefix", ~S|"#{name}.roles_json"|},
    {"prefix: option", ~S|%Query{prefix: parent_prefix}|},
    {"Ecto source", ~S|from(u in "users", select: u.id)|},
    {"raw query call", ~S|plan.query|},
    {"raw query call", ~S|preload_level_query(node, keys)|},
    {"SQL statement literal", ~S|"select a column"|},
    {"SQL statement literal", ~S|"SELECTION failed"|}
  ]

  @rules Map.merge(@stored_table_rules, @raw_query_rules)

  test "the rule patterns match what they should and nothing else" do
    for {rule, sample} <- @must_match do
      assert Regex.match?(Map.fetch!(@rules, rule), sample), "#{rule} should match #{sample}"
    end

    for {rule, sample} <- @must_not_match do
      refute Regex.match?(Map.fetch!(@rules, rule), sample), "#{rule} should not match #{sample}"
    end
  end

  test "the data layer lists name real files" do
    for path <- @data_layers ++ @transaction_control do
      assert File.exists?(Path.join(@lib, path)), "#{path} does not exist"
    end
  end

  test "stored-table SQL stays in the data layers" do
    files = source_files()
    assert files != []

    offenders =
      for path <- files,
          not under?(path, @data_layers),
          rule <- violated(path),
          do: {path, rule}

    assert offenders == []
  end

  defp source_files do
    @lib |> Path.join("**/*.ex") |> Path.wildcard() |> Enum.map(&Path.relative_to(&1, @lib))
  end

  defp under?(path, prefixes), do: Enum.any?(prefixes, &String.starts_with?(path, &1))

  defp violated(path) do
    code = code(Path.join(@lib, path))
    raw? = not under?(path, @transaction_control)
    rules = if raw?, do: @rules, else: @stored_table_rules
    for {rule, pattern} <- rules, Regex.match?(pattern, code), do: rule
  end

  defp code(path) do
    path
    |> File.read!()
    |> Code.string_to_quoted!()
    |> Macro.prewalk(fn
      {:@, _, [{attribute, _, _}]} when attribute in @doc_attributes -> nil
      node -> node
    end)
    |> Macro.to_string()
  end
end
