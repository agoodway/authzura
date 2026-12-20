defmodule Authzura.NativeFilterEncodeTest do
  @moduledoc """
  Generated Hasura expressions, parsed in permission mode, encode to a native
  document that survives storage as `jsonb` and parses back to the same tree.
  The same holds for generated presets. A check is parsed by the same function
  as a filter, so it is covered by the same property under its own draws.

  Numbers are compared by value, as `jsonb` rewrites some (`1000.0` is stored
  as `1000`); everything else must come back identical.
  """

  use Authzura.DataCase, async: true
  use ExUnitProperties

  alias Authzura.Adapters.Postgres
  alias Authzura.Gen.{Catalog, Filter}
  alias Authzura.Parity.Fixture
  alias Authzura.Sources.Hasura.{BoolExp, Metadata}
  alias Authzura.Sources.Native.Filter, as: Native

  @moduletag :property
  @roots Enum.filter(Catalog.tracked(), &Catalog.where_root?/1)
  @column_kinds [:int, :float, :text, :char, :bool, :uuid, :time, :jsonb]
  # Whole floats the jsonb storage rewrites, which the seed pools never hold.
  @whole_floats [1000.0, 12_345.0, 1.0e22, -1000.0, 0.0, -0.0]

  setup do
    {:ok, tables, fks} = Postgres.introspect(Repo, Catalog.tracked())

    {tables, _diagnostics} =
      Metadata.resolve_relationships(Fixture.metadata(), "default", tables, fks)

    %{tables: tables}
  end

  defp ctx(tables, ref), do: %{table: Map.fetch!(tables, ref), tables: tables, adapter: Postgres}

  defp parse_hasura(tables, ref, filter) do
    {:ok, ast} =
      BoolExp.parse(filter, :permission, %{
        table: tables[ref],
        tables: tables,
        adapter: Postgres,
        limits: Metadata.permission_limits()
      })

    ast
  end

  # The document as `jsonb` stores and returns it.
  defp stored(doc), do: Repo.query!("SELECT $1::jsonb", [doc]).rows |> hd() |> hd()

  defp assert_round_trip(tables, ref, ast) do
    assert {:ok, doc} = Native.encode(ast)
    assert {:ok, restored} = Native.parse(stored(doc), :system, ctx(tables, ref))
    assert same?(restored, ast), "#{inspect(ast)} came back as #{inspect(restored)}"
  end

  # Equal, with numbers (and decimals) compared by value.
  defp same?(%Decimal{} = a, %Decimal{} = b), do: Decimal.compare(a, b) == :eq
  defp same?(a, b) when is_number(a) and is_number(b), do: a == b
  defp same?(a, b) when is_tuple(a) and is_tuple(b), do: same?(Tuple.to_list(a), Tuple.to_list(b))

  defp same?(a, b) when is_list(a) and is_list(b),
    do: length(a) == length(b) and Enum.all?(Enum.zip(a, b), fn {x, y} -> same?(x, y) end)

  defp same?(a, b) when is_map(a) and is_map(b) and not is_struct(a) and not is_struct(b),
    do:
      Enum.sort(Map.keys(a)) == Enum.sort(Map.keys(b)) and
        same?(Map.to_list(a) |> Enum.sort(), Map.to_list(b) |> Enum.sort())

  defp same?(a, b), do: a === b

  # A filter with a whole-float comparison added on one of the table's float columns.
  defp with_whole_float(ref, filter) do
    case for name <- Catalog.names(ref), Catalog.kind(ref, name) == :float, do: name do
      [] -> constant(filter)
      columns -> map({member_of(columns), member_of(@whole_floats)}, &add_float(filter, &1))
    end
  end

  defp add_float(filter, {column, float}),
    do: %{"_and" => [filter, %{column => %{"_gte" => float}}]}

  property "a permission filter survives encode, jsonb storage and parse", %{tables: tables} do
    check all ref <- member_of(@roots),
              filter <- Filter.permission(ref),
              filter != %{},
              filter <- with_whole_float(ref, filter),
              max_runs: 300 do
      assert_round_trip(tables, ref, parse_hasura(tables, ref, filter))
    end
  end

  property "a check survives encode, jsonb storage and parse", %{tables: tables} do
    check all ref <- member_of(@roots),
              filter <- Filter.permission(ref, join_lift: true),
              filter != %{},
              max_runs: 150 do
      assert_round_trip(tables, ref, parse_hasura(tables, ref, filter))
    end
  end

  property "presets survive encode, jsonb storage and parse", %{tables: tables} do
    check all ref <- member_of(@roots),
              raw <- presets(ref),
              raw != %{},
              max_runs: 300 do
      %{columns: columns} = Map.fetch!(tables, ref)

      presets =
        Map.new(raw, fn {name, value} ->
          assert {:ok, cast} =
                   BoolExp.operand(value, :column, Map.fetch!(columns, name), Postgres)

          {name, cast}
        end)

      assert {:ok, doc} = Native.encode_presets(presets)
      assert {:ok, restored} = Native.parse_presets(stored(doc), ctx(tables, ref))
      assert same?(restored, presets)
    end
  end

  describe "numbers and objects stored as jsonb" do
    setup %{tables: tables} do
      pick = fn kind ->
        Enum.find_value(tables, fn {ref, table} ->
          Enum.find_value(table.columns, fn {name, column} ->
            if column.base_kind == kind and ref in @roots, do: {ref, name}
          end)
        end)
      end

      %{numeric: pick.(:numeric), jsonb: pick.(:jsonb)}
    end

    defp compare(column, op, value), do: {:compare, column, op, {:literal, value}}

    test "numeric literals that jsonb rewrites read back equal by value", %{
      tables: tables,
      numeric: {ref, column}
    } do
      for float <- [1000.0, 1.0e22, -0.0, 12_345.0, 1.5, 7.0] do
        decimal = Decimal.from_float(float)

        assert {:ok, {:literal, ^decimal}} =
                 BoolExp.operand(float, :column, tables[ref].columns[column], Postgres)

        for ast <- [compare(column, :eq, decimal), compare(column, :in, [decimal])] do
          assert_round_trip(tables, ref, ast)
        end
      end
    end

    test "objects and numbers in a jsonb column read back", %{
      tables: tables,
      jsonb: {ref, column}
    } do
      for {op, value} <- [
            {:contains, 1000.0},
            {:contains, %{}},
            {:contained_in, %{}},
            {:contains, %{"a" => 1, "b" => %{"c" => [1, 2.5, "x", nil, true]}, "d" => "e"}},
            {:contained_in, %{"z" => 1000.0, "y" => [%{}, []]}}
          ] do
        assert_round_trip(tables, ref, compare(column, op, value))
      end
    end

    test "every non-number value comes back identical", %{tables: tables, jsonb: {ref, column}} do
      ast = compare(column, :contains, %{"a" => "x", "b" => [true, nil, %{}]})
      assert {:ok, doc} = Native.encode(ast)
      assert {:ok, ^ast} = Native.parse(stored(doc), :system, ctx(tables, ref))
    end
  end

  # Raw Hasura `set` values: a pool literal per column, or a session variable.
  defp presets(ref) do
    columns =
      for name <- Catalog.names(ref),
          Catalog.kind(ref, name) in @column_kinds,
          Catalog.pool(ref, name) != [],
          do: name

    columns
    |> Enum.map(&{&1, preset_value(ref, &1)})
    |> Map.new()
    |> optional_map()
  end

  defp preset_value(ref, name) do
    pool = member_of(Catalog.pool(ref, name))

    case Catalog.kind(ref, name) do
      :int -> one_of([pool, constant("X-Hasura-User-Id")])
      :float -> one_of([pool, member_of(@whole_floats)])
      _kind -> pool
    end
  end
end
