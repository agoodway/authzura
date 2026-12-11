defmodule Authzura.FilterRulesTest do
  use ExUnit.Case, async: true

  alias Authzura.Adapters.Postgres
  alias Authzura.FilterRules
  alias Authzura.Model.Column

  test "limits stay in AST units" do
    assert FilterRules.input_limits() == %{binding_depth: 0, syntactic_depth: 8, nodes: 100}

    assert FilterRules.permission_limits() == %{
             binding_depth: 15,
             syntactic_depth: 32,
             nodes: 1000
           }
  end

  test "rejects excess depth, bindings and nodes before descending" do
    for {depth, binding, count, reason} <- [
          {9, 0, 0, :too_deep},
          {1, 1, 0, :too_deep},
          {1, 0, 100, :too_large}
        ] do
      at = %{depth: depth, binding: binding, rpath: ["id"]}
      state = %{limits: FilterRules.input_limits(), nodes: count, errors: [], halted?: false}

      assert {nil, %{errors: [{["id"], ^reason}]}} =
               FilterRules.node(at, state, fn _, _ -> flunk("descended") end)
    end
  end

  test "literal ranges are checked by the adapter" do
    col = %Column{name: "id", pg_type: "int2", base_kind: :integer, ecto_type: :integer}

    assert {:ok, {:literal, 32_767}} =
             FilterRules.cast({:literal, 32_767}, :column, col, Postgres, :input)

    assert {:error, {:invalid_literal, _}} =
             FilterRules.cast({:literal, 32_768}, :column, col, Postgres, :input)
  end

  test "pattern boundaries and backreferences" do
    assert :ok = FilterRules.pattern(:like, {:literal, String.duplicate("a", 1024)}, :input)

    for {op, text, reason} <- [
          {:regex, ~S/(a)\1/, :backreference},
          {:like, "a\\", :trailing_escape},
          {:like, String.duplicate("a", 1025), :pattern_too_long}
        ] do
      assert {:error, {:invalid_literal, ^reason}} =
               FilterRules.pattern(op, {:literal, text}, :input)

      assert :ok = FilterRules.pattern(op, {:literal, text}, :permission)
    end
  end

  test "caps on lists and pattern count" do
    pattern = {:compare, "name", :like, {:literal, "a"}}
    refute FilterRules.too_many_patterns?({:or, List.duplicate(pattern, 16)})
    assert FilterRules.too_many_patterns?({:or, List.duplicate(pattern, 17)})
    refute FilterRules.long_list?({:compare, "id", :in, {:literal, List.duplicate(1, 10_000)}})
    assert FilterRules.long_list?({:compare, "id", :in, {:literal, List.duplicate(1, 10_001)}})
  end
end
