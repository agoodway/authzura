defmodule Authzura.Sources.Native.DeriveTest do
  use ExUnit.Case, async: true

  alias Authzura.Adapters.Postgres
  alias Authzura.Model.{Column, Diagnostic, Permission, Relationship, Snapshot, Table}
  alias Authzura.Sources.Native.Derive

  @ref {"public", "users"}
  @owner {:compare, "id", :eq, {:session, "x-hasura-user-id"}}
  @select %Permission{
    table: @ref,
    role: "base",
    operation: :select,
    columns: ["id", "title"],
    limit: 50,
    root_fields: [:select, :select_by_pk],
    allow_aggregations: true,
    filter: @owner
  }
  @update %Permission{
    table: @ref,
    role: "base",
    operation: :update,
    columns: ["title", "salary"],
    presets: %{"id" => {:literal, 1}},
    filter: {:and, []},
    check: @owner
  }
  @ctx %{adapter: Postgres, session_variables: MapSet.new()}
  @visible %{"title" => %{"eq" => "a"}}
  @restriction %{"v" => 1, "where" => @visible}
  @row %{
    table: @ref,
    operation: :select,
    columns: ["id", "title", "salary"],
    filter: @restriction,
    check: nil,
    row_limit: 10,
    allow_aggregations: false,
    root_fields: ["select", "select_aggregate"]
  }

  defp snapshot(grants) do
    columns =
      Map.new(~w(id title salary), fn name ->
        {name, %Column{name: name, pg_type: "text", base_kind: :text, ecto_type: :string}}
      end)

    rel = %Relationship{name: "boss", target: @ref, mapping: [{"id", "id"}], kind: :object}

    table = %Table{
      schema: "public",
      name: "users",
      columns: columns,
      relationships: %{"boss" => rel}
    }

    permissions = Map.new(grants, fn grant -> {{"base", @ref, grant.operation}, grant} end)

    %Snapshot{
      version: 1,
      roles: %{"base" => %{name: "reader", system?: true}},
      tables: %{@ref => table},
      permissions: permissions
    }
  end

  defp overlay(rows, grants) do
    raw = %{
      id: "derived",
      tenant_id: "first",
      base_role_id: "base",
      version: 2,
      permissions: rows
    }

    Derive.effective(raw, snapshot(grants), @ctx)
  end

  defp derive(row, grants) do
    overlay = overlay([row], grants)
    Map.fetch!(overlay.permissions, {"derived", @ref, row.operation})
  end

  defp write(op) do
    %{
      @row
      | operation: op,
        columns: if(op == :delete, do: [], else: ["title"]),
        row_limit: nil,
        root_fields: nil
    }
  end

  test "the overlay keeps its identity and indexes only requested operations" do
    result = overlay([@row], [@select, @update])

    assert %{
             role_id: "derived",
             tenant: "first",
             base_id: "base",
             base_name: "reader",
             version: 2,
             system_seq: nil,
             diagnostics: []
           } = result

    assert Map.keys(result.permissions) == [{"derived", @ref, :select}]
  end

  test "columns and roots intersect, filters stay separate, aggregation needs both grants" do
    permission = derive(@row, [@select])
    assert permission.status == :ok
    assert permission.role == "derived"
    assert permission.filter == @owner
    assert permission.fenced_filter == {:compare, "title", :eq, {:literal, "a"}}
    assert permission.columns == ["id", "title"]
    assert permission.root_fields == [:select]
    refute permission.allow_aggregations
    row = %{@row | root_fields: nil, allow_aggregations: true}
    assert derive(row, [@select]).allow_aggregations
    refute derive(row, [%{@select | allow_aggregations: false}]).allow_aggregations
    assert derive(row, [@select]).root_fields == @select.root_fields
    assert derive(row, [%{@select | root_fields: :all}]).root_fields == :all
  end

  test "the stricter row limit applies with nil as unlimited" do
    for {tenant, base, expected} <- [
          {10, 50, 10},
          {50, 10, 10},
          {nil, 10, 10},
          {50, nil, 50},
          {nil, nil, nil}
        ] do
      assert derive(%{@row | row_limit: tenant}, [%{@select | limit: base}]).limit == expected
    end
  end

  test "base narrowed later" do
    narrower = Permission.indexed(%{@select | columns: ["title"]})
    assert derive(@row, [narrower]).columns == ["title"]
    assert derive(%{@row | columns: ["id"]}, [narrower]).columns == []
  end

  test "a missing or denied base operation grants nothing" do
    for grants <- [[], [%{@select | status: {:denied, []}}]] do
      assert {:denied, [%Diagnostic{reason: :not_in_base}]} = derive(@row, grants).status
    end

    assert {:denied, [%Diagnostic{reason: :not_in_base}]} =
             derive(write(:update), [@select]).status
  end

  test "a write requires a non-denied base select" do
    for grants <- [[@update], [@update, %{@select | status: {:denied, []}}]] do
      assert {:denied, [%Diagnostic{reason: :write_requires_base_select}]} =
               derive(write(:update), grants).status
    end
  end

  test "writes inherit presets, backend_only and check, guarded by base select" do
    row = %{write(:update) | check: @restriction}
    permission = derive(row, [@select, %{@update | backend_only: true}])
    assert permission.status == :ok
    assert permission.backend_only
    assert permission.presets == @update.presets
    assert permission.filter == @update.filter
    assert permission.check == @owner
    assert permission.fence_guard == @owner
    assert permission.fenced_check == {:compare, "title", :eq, {:literal, "a"}}
    assert permission.fenced_filter == permission.fenced_check
    altered = Map.put(row, :presets, %{"v" => 1, "set" => %{"id" => 3}})
    assert {:denied, _} = derive(altered, [@select, @update]).status
  end

  test "a backend-only select remains restricted and cannot authorize a tenant write" do
    select = %{@select | backend_only: true}
    assert %Permission{status: :ok, backend_only: true} = derive(@row, [select])
    assert {:denied, _} = derive(write(:update), [select, @update]).status
  end

  test "write guards survive omitted tenant predicates" do
    for op <- [:insert, :update, :delete] do
      grant = %{
        @update
        | operation: op,
          filter: if(op != :insert, do: {:and, []}),
          check: if(op == :insert, do: @owner)
      }

      result = derive(%{write(op) | filter: nil}, [@select, grant])
      assert result.status == :ok
      assert result.fence_guard == @owner
      assert result.fenced_filter == if(op != :insert, do: {:and, []})
      assert result.fenced_check == if(op != :delete, do: {:and, []})
    end
  end

  test "hidden-column probe refused in every position" do
    hidden = %{"salary" => %{"gt" => "100"}}

    for expr <- [hidden, %{"and" => [hidden]}, %{"or" => [hidden]}, %{"not" => hidden}],
        {row, key} <- [{@row, :filter}, {write(:update), :filter}, {write(:update), :check}] do
      probe = Map.put(row, key, %{"v" => 1, "where" => expr})

      assert {:denied, [%Diagnostic{reason: {:unknown_field, "salary"}}]} =
               derive(probe, [@select, @update]).status
    end
  end

  test "inapplicable fields and limits outside Postgres integer range deny" do
    for row <- [
          %{@row | row_limit: 2_147_483_648},
          %{write(:update) | row_limit: 1},
          %{write(:update) | allow_aggregations: true},
          %{write(:update) | root_fields: ["select"]},
          %{write(:delete) | columns: ["title"]}
        ] do
      assert {:denied, _} = derive(row, [@select, %{@update | operation: row.operation}]).status
    end
  end

  test "copy preserves nested supported conjunctions" do
    group = %{"and" => [@visible, %{"salary" => %{"eq" => "1"}}]}
    filter = %{"v" => 1, "where" => %{"and" => [group]}}
    row = Map.merge(@row, %{role_id: "base", filter: filter})
    assert {[copy], [_]} = Derive.strip_to_tenant_rules([row], snapshot([@select]), @ctx)
    assert inspect(copy.filter) =~ "title"
  end

  test "copying removes unsupported clauses with a diagnostic for each" do
    exists = %{"exists" => %{"table" => ["public", "users"], "where" => @visible}}

    clauses = [
      exists,
      %{"boss" => @visible},
      %{"title" => %{"match" => "x"}},
      %{"salary" => %{"eq" => "1"}},
      %{"id" => %{"eq" => %{"session" => "hidden"}}}
    ]

    filter = %{"v" => 1, "where" => %{"and" => [@visible | clauses]}}
    row = Map.merge(@row, %{role_id: "base", filter: filter})
    assert {[copy], issues} = Derive.strip_to_tenant_rules([row], snapshot([@select]), @ctx)
    assert length(issues) == length(clauses)
    assert derive(copy, [@select]).status == :ok
    assert inspect(copy.filter) =~ "title"
    refute inspect(copy.filter) =~ "exists"
  end
end
