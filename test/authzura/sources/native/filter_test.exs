defmodule Authzura.Sources.Native.FilterTest do
  use ExUnit.Case, async: true

  alias Authzura.Adapters.Postgres
  alias Authzura.Model.{Column, Relationship, Table}
  alias Authzura.Sources.Native.Filter

  @orgs {"public", "orgs"}
  @status %Column{name: "status", pg_type: "text", base_kind: :text, ecto_type: :string}
  @id %Column{name: "id", pg_type: "int2", base_kind: :integer, ecto_type: :integer}
  @data %Column{name: "data", pg_type: "jsonb", base_kind: :jsonb, ecto_type: :map}
  @num %Column{name: "num", pg_type: "numeric", base_kind: :numeric, ecto_type: :decimal}
  @day %Column{name: "day", pg_type: "date", base_kind: :date, ecto_type: :date}
  @naive %Column{
    name: "naive",
    pg_type: "timestamp",
    base_kind: :timestamp,
    ecto_type: :naive_datetime_usec
  }
  @zoned %Column{
    name: "zoned",
    pg_type: "timestamptz",
    base_kind: :timestamptz,
    ecto_type: :utc_datetime_usec
  }
  @org %Relationship{name: "org", kind: :object, target: @orgs, mapping: [{"id", "id"}]}
  @table %Table{
    schema: "public",
    name: "articles",
    columns: %{
      "status" => @status,
      "id" => @id,
      "data" => @data,
      "num" => @num,
      "day" => @day,
      "naive" => @naive,
      "zoned" => @zoned
    },
    relationships: %{"org" => @org}
  }
  @ctx %{
    table: @table,
    tables: %{@orgs => %Table{schema: "public", name: "orgs", columns: %{"id" => @id}}},
    adapter: Postgres,
    allowed_columns: MapSet.new(["status", "id"]),
    session_variables: MapSet.new(["x-hasura-user-id"])
  }
  @regex ~w(match not.match imatch not.imatch similar not.similar)

  defp parse(expr, mode \\ :system)
  defp parse(expr, :input), do: Filter.parse(expr, :input, @ctx)
  defp parse(expr, mode), do: Filter.parse(%{"v" => 1, "where" => expr}, mode, @ctx)
  defp status(key, value), do: %{"status" => %{key => value}}

  test "maps scalar, list and pattern operators and keeps SQL patterns unchanged" do
    for {key, op} <- [
          {"eq", :eq},
          {"neq", :neq},
          {"lt", :lt},
          {"lte", :lte},
          {"gt", :gt},
          {"gte", :gte},
          {"like", :like},
          {"not.like", :nlike},
          {"ilike", :ilike},
          {"not.ilike", :nilike},
          {"match", :regex},
          {"not.match", :nregex},
          {"imatch", :iregex},
          {"not.imatch", :niregex},
          {"similar", :similar},
          {"not.similar", :nsimilar}
        ] do
      assert {:ok, {:compare, "status", ^op, {:literal, "a*"}}} = parse(status(key, "a*"))
    end

    for {key, op} <- [{"in", :in}, {"not.in", :nin}] do
      assert {:ok, {:compare, "status", ^op, {:literal, ["a"]}}} = parse(status(key, ["a"]))
    end

    for {value, expected} <- [{nil, true}, {"not.null", false}] do
      assert {:ok, {:compare, "status", :is_null, {:literal, ^expected}}} =
               parse(status("is", value))
    end

    assert {:error, _} = parse(status("is", false))
  end

  test "jsonb operands require tags for objects" do
    for {key, op} <- [{"cs", :contains}, {"cd", :contained_in}] do
      assert {:ok, {:compare, "data", ^op, {:literal, %{"a" => 1}}}} =
               parse(%{"data" => %{key => %{"literal" => %{"a" => 1}}}})

      assert {:error, [{["data", ^key], :invalid_operand}]} =
               parse(%{"data" => %{key => %{"a" => 1}}})
    end

    for {op, operand} <- [has_key: "a", has_keys_any: ["a"], has_keys_all: ["a"]] do
      assert {:ok, {:compare, "data", ^op, {:literal, ^operand}}} =
               parse(%{"data" => %{Atom.to_string(op) => operand}})
    end
  end

  test "unknown operators have precise paths" do
    for op <- ~w(ov fts isdistinct _cast jsonb_path_match) do
      assert {:error, [{["status", ^op], {:unknown_operator, ^op}}]} = parse(status(op, "a"))
    end
  end

  test "stored version is required and cannot be bypassed" do
    for mode <- [:system, :tenant], version <- [nil, 1.0, 2] do
      assert {:error, [{[], :unsupported_format_version}]} =
               Filter.parse(%{"v" => version, "where" => %{}}, mode, @ctx)

      assert {:error, [{[], :unsupported_format_version}]} =
               Filter.parse(%{"where" => %{}}, mode, @ctx)
    end
  end

  test "only session tags read session values" do
    assert {:ok, {:compare, "id", :eq, {:session, "x-hasura-user-id"}}} =
             parse(%{"id" => %{"eq" => %{"session" => "User-Id"}}}, :tenant)

    assert {:ok, {:compare, "status", :eq, {:literal, "x-hasura-user-id"}}} =
             parse(status("eq", "x-hasura-user-id"))

    assert {:error, [{_, :session_variable_not_allowed}]} =
             parse(status("eq", %{"session" => "role"}), :tenant)

    assert {:error, [{_, :invalid_operand}]} =
             parse(status("eq", %{"session" => "role", "literal" => "a"}))
  end

  test "invalid literals and incompatible operators are refused by the adapter" do
    assert {:error, [{_, {:invalid_literal, _}}]} = parse(%{"id" => %{"eq" => 32_768}})
    assert {:error, [{_, {:operator_type_mismatch, "cs", "text"}}]} = parse(status("cs", "s"))
  end

  test "tenant checks visibility before inspecting any operator" do
    for key <- ["data", "missing"], op <- ["eq", "match", "unknown"] do
      assert {:error, [{["and", "0", "or", "0", "not", ^key], {:unknown_field, ^key}}]} =
               parse(%{"and" => [%{"or" => [%{"not" => %{key => %{op => 1}}}]}]}, :tenant)
    end
  end

  test "only system filters can change bindings" do
    where = %{"id" => %{"eq" => 2}}
    rel = %{"org" => where}
    exists = %{"exists" => %{"table" => ["public", "orgs"], "where" => where}}
    assert {:ok, {:relationship, "org", {:compare, "id", :eq, {:literal, 2}}}} = parse(rel)
    assert {:ok, {:exists, @orgs, {:compare, "id", :eq, {:literal, 2}}}} = parse(exists)

    for expr <- [rel, exists] do
      assert {:error, [{_, :not_allowed_in_tenant_filter}]} = parse(expr, :tenant)
      assert {:error, [{_, :relationship_in_input}]} = parse(expr, :input)
    end
  end

  test "tenant filters cannot run regular expressions" do
    for op <- @regex do
      assert {:error, [{_, :pattern_not_allowed}]} = parse(status(op, "x"), :tenant)
    end
  end

  test "tenant and input limits count logical nodes and refuse unsafe patterns" do
    for mode <- [:tenant, :input] do
      nested = Enum.reduce(1..8, status("eq", "a"), fn _, expr -> %{"not" => expr} end)
      assert {:error, [{_, :too_deep}]} = parse(nested, mode)

      assert {:error, [{_, :too_large}]} =
               parse(%{"or" => List.duplicate(status("eq", "a"), 100)}, mode)

      assert {:error, [{_, {:invalid_literal, :pattern_too_long}}]} =
               parse(status("like", String.duplicate("a", 1025)), mode)

      assert {:error, [{_, {:invalid_literal, :trailing_escape}}]} =
               parse(status("ilike", "a\\"), mode)
    end

    assert {:error, [{_, {:too_many, :list}}]} =
             parse(status("in", List.duplicate("a", 10_001)), :tenant)

    assert {:error, [{_, {:too_many, :patterns}}]} =
             parse(%{"and" => List.duplicate(status("like", "a"), 17)}, :tenant)
  end

  test "list limits apply before casting invalid elements" do
    for mode <- [:input, :tenant] do
      values = List.duplicate("not-an-integer", 10_001)
      assert {:error, [{_, {:too_many, :list}}]} = parse(%{"id" => %{"in" => values}}, mode)
    end
  end

  test "stored timestamps need an explicit offset" do
    time = %Column{
      name: "status",
      pg_type: "timestamptz",
      base_kind: :timestamptz,
      ecto_type: :utc_datetime_usec
    }

    ctx = put_in(@ctx, [:table, Access.key!(:columns), "status"], time)

    for mode <- [:system, :tenant] do
      assert {:error, [{_, {:invalid_literal, _}}]} =
               Filter.parse(
                 %{"v" => 1, "where" => status("eq", "2026-01-01T00:00:00")},
                 mode,
                 ctx
               )
    end
  end

  test "input accepts a bare expression and refuses sessions, backreferences and null comparisons" do
    assert {:ok, {:compare, "status", :eq, {:literal, "test"}}} =
             parse(status("eq", "test"), :input)

    assert {:error, [{_, :session_reference}]} =
             parse(status("eq", %{"session" => "role"}), :input)

    assert {:error, [{_, {:invalid_literal, :backreference}}]} =
             parse(status("match", "(a)\\1"), :input)

    assert {:error, [{_, :null_operand}]} = parse(status("eq", nil), :input)
    assert {:error, [{_, :null_operand}]} = parse(status("eq", %{"literal" => nil}), :tenant)
  end

  test "presets cast session and literal values and reject an unknown column" do
    set = %{"status" => "published", "id" => %{"session" => "user-id"}}

    assert {:ok, %{"status" => {:literal, "published"}, "id" => {:session, "x-hasura-user-id"}}} =
             Filter.parse_presets(%{"v" => 1, "set" => set}, @ctx)

    assert {:error, [{["oops"], {:unknown_field, "oops"}}]} =
             Filter.parse_presets(%{"v" => 1, "set" => %{"oops" => 1}}, @ctx)
  end

  describe "encode/1" do
    @text_ops [
      :eq,
      :neq,
      :gt,
      :gte,
      :lt,
      :lte,
      :like,
      :nlike,
      :ilike,
      :nilike,
      :regex,
      :nregex,
      :iregex,
      :niregex,
      :similar,
      :nsimilar
    ]

    defp one_of_each do
      scalar = for op <- @text_ops, do: {:compare, "status", op, {:literal, "a*"}}
      lists = for op <- [:in, :nin], do: {:compare, "status", op, {:literal, ["a", "b"]}}
      nulls = for bool <- [true, false], do: {:compare, "status", :is_null, {:literal, bool}}

      json =
        for {op, value} <- [
              {:contains, %{"a" => 1}},
              {:contained_in, %{"a" => 1}},
              {:has_key, "a"},
              {:has_keys_any, ["a"]},
              {:has_keys_all, ["a"]}
            ],
            do: {:compare, "data", op, {:literal, value}}

      eq = {:compare, "id", :eq, {:literal, 1}}

      scalar ++
        lists ++
        nulls ++
        json ++
        [
          eq,
          {:and, [eq, {:compare, "id", :gt, {:session, "x-hasura-user-id"}}]},
          {:or, [eq]},
          {:and, []},
          {:or, []},
          {:not, eq},
          {:relationship, "org", {:compare, "id", :eq, {:literal, 2}}},
          {:exists, @orgs, {:not, {:compare, "id", :eq, {:session, "x-hasura-user-id"}}}}
        ]
    end

    defp round_trip(ast) do
      assert {:ok, %{"v" => 1, "where" => _} = doc} = Filter.encode(ast)
      doc |> Jason.encode!() |> Jason.decode!() |> Filter.parse(:system, @ctx)
    end

    test "every operator encodes to a document that parses back to the same tree" do
      for ast <- one_of_each() do
        assert {:ok, ^ast} = round_trip(ast)
      end
    end

    test "a session variable is written in bare form" do
      ast = {:compare, "id", :eq, {:session, "x-hasura-org-id"}}

      assert {:ok, %{"v" => 1, "where" => %{"id" => %{"eq" => %{"session" => "org-id"}}}}} =
               Filter.encode(ast)

      assert {:ok, ^ast} = round_trip(ast)
    end

    test "a session name the parser would change is unencodable" do
      for name <- ["x-hasura-", "x-authzura-id", "X-Hasura-Id", "x-hasura-x-hasura-id", "id"] do
        assert {:error, :unencodable} = Filter.encode({:compare, "id", :eq, {:session, name}})
      end
    end

    test "a map literal is wrapped so it cannot be read as a tag" do
      ast = {:compare, "data", :contains, {:literal, %{"session" => "x"}}}

      assert {:ok, %{"where" => %{"data" => %{"cs" => %{"literal" => %{"session" => "x"}}}}}} =
               Filter.encode(ast)

      assert {:ok, ^ast} = round_trip(ast)
    end

    test "null literals round trip" do
      ast = {:compare, "status", :eq, {:literal, nil}}
      assert {:ok, ^ast} = round_trip(ast)
    end

    test "numeric, date, timestamp and timestamptz literals, alone and in an `in` list, survive the JSON round trip" do
      cases = [
        {"num", [Decimal.new(5), Decimal.new("1.5"), Decimal.new("-0.25")]},
        {"day", [~D[2024-02-29]]},
        {"naive", [~N[2024-01-02 03:04:05.000000], ~N[2024-01-02 03:04:05.123456]]},
        {"zoned", [~U[2024-01-02 03:04:05.000000Z], ~U[2024-01-02 03:04:05.123456Z]]}
      ]

      for {column, values} <- cases, value <- values do
        literal = {:compare, column, :eq, {:literal, value}}
        assert {:ok, ^literal} = round_trip(literal)
      end

      for {column, values} <- cases do
        list = {:compare, column, :in, {:literal, values}}
        assert {:ok, ^list} = round_trip(list)
      end
    end

    test "a numeric literal that no JSON number reads back to is unencodable" do
      for precise <- [Decimal.new("0.1000000000000000055511151231257827"), Decimal.new("1.50")] do
        assert {:error, :unencodable} = Filter.encode({:compare, "num", :eq, {:literal, precise}})
      end
    end

    test "a name, key or string that is not valid text is unencodable" do
      for bad <- [<<97, 0>>, <<255>>] do
        for ast <- [
              {:compare, bad, :eq, {:literal, 1}},
              {:relationship, bad, {:and, []}},
              {:exists, {bad, "orgs"}, {:and, []}},
              {:exists, {"public", bad}, {:and, []}},
              {:compare, "status", :eq, {:literal, bad}},
              {:compare, "data", :contains, {:literal, %{bad => 1}}},
              {:compare, "data", :contains, {:literal, %{"a" => [bad]}}},
              {:compare, "id", :eq, {:session, "x-hasura-" <> bad}}
            ] do
          assert {:error, :unencodable} = Filter.encode(ast)
        end

        assert {:error, :unencodable} = Filter.encode_presets(%{bad => {:literal, 1}})
      end
    end

    test "a session name is written only when the parser folds it back to itself" do
      for name <- ["x-hasura-Id", "x-hasura-x-authzura-id", "x-authzura-id", "id"] do
        assert {:error, :unencodable} = Filter.encode({:compare, "id", :eq, {:session, name}})
      end

      assert {:ok, %{"where" => %{"id" => %{"eq" => %{"session" => "a-b_c"}}}}} =
               Filter.encode({:compare, "id", :eq, {:session, "x-hasura-a-b_c"}})
    end

    test "is_null encodes both truth values" do
      assert {:ok, %{"where" => %{"status" => %{"is" => nil}}}} =
               Filter.encode({:compare, "status", :is_null, {:literal, true}})

      assert {:ok, %{"where" => %{"status" => %{"is" => "not.null"}}}} =
               Filter.encode({:compare, "status", :is_null, {:literal, false}})

      assert {:error, :unencodable} =
               Filter.encode({:compare, "status", :is_null, {:session, "x-hasura-a"}})
    end

    test "an unknown node or operator is :unencodable, never a raise" do
      for ast <- [
            {:compare, "status", :bogus, {:literal, 1}},
            {:compare, "status", :eq, {:other, 1}},
            {:compare, "status", :eq, {:literal, self()}},
            {:compare, "status", :eq, {:literal, <<255>>}},
            {:compare, "status", :eq, {:literal, %{a: 1}}},
            {:compare, :status, :eq, {:literal, 1}},
            {:compare, "not", :eq, {:literal, 1}},
            {:compare, "exists", :eq, {:literal, 1}},
            {:relationship, "and", {:and, []}},
            {:bogus, 1},
            {:and, [{:bogus, 1}]},
            {:exists, :nope, {:and, []}},
            nil
          ] do
        assert {:error, :unencodable} = Filter.encode(ast)
      end
    end
  end

  describe "encode_presets/1" do
    test "round-trips literals and session values, and gives nil for %{}" do
      presets = %{
        "status" => {:literal, "published"},
        "id" => {:session, "x-hasura-user-id"},
        "num" => {:literal, Decimal.new("2.5")},
        "day" => {:literal, ~D[2024-01-02]},
        "data" => {:literal, %{"a" => 1}},
        "zoned" => {:literal, ~U[2024-01-02 03:04:05.000000Z]},
        "naive" => {:literal, ~N[2024-01-02 03:04:05.000000]}
      }

      assert {:ok, %{"v" => 1, "set" => %{"id" => %{"session" => "user-id"}}} = doc} =
               Filter.encode_presets(presets)

      assert {:ok, ^presets} =
               doc |> Jason.encode!() |> Jason.decode!() |> Filter.parse_presets(@ctx)

      assert {:ok, nil} = Filter.encode_presets(%{})
    end

    test "an unencodable value fails the whole set" do
      assert {:error, :unencodable} = Filter.encode_presets(%{"status" => {:literal, self()}})
      assert {:error, :unencodable} = Filter.encode_presets(%{"status" => :nope})
    end
  end
end
