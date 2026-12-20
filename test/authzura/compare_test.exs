defmodule Authzura.CompareTest do
  use ExUnit.Case, async: true

  alias Authzura.Compare
  alias Authzura.Compare.Difference
  alias Authzura.Model.{Diagnostic, Permission, Relationship, Snapshot, Table}

  doctest Authzura.Compare

  @posts {"public", "posts"}
  @users {"public", "users"}
  @search {"public", "search_posts"}
  @reader "8d3c1f0a-6a55-4c0b-9a5e-0f6f5c3b2a10"
  @secret "literal-marker"
  @computed {:unsupported, :computed_fields}

  # Permission keys that are not compared: the address; `status`, whose denials
  # are differences of their own; `column_set`, built from `columns`; and the
  # fenced fields, which only a tenant role has and a system snapshot leaves nil.
  @not_compared ~w(role table operation status column_set fenced_filter fenced_check fence_guard)a

  defp hasura, do: snapshot("reader", %{}, "x-hasura-org-id")

  defp native,
    do: snapshot(@reader, %{@reader => %{name: "reader", system?: true}}, "x-authzura-org-id")

  defp snapshot(role, roles, session) do
    owned = {:compare, "org_id", :eq, {:session, session}}
    title = {:compare, "title", :neq, {:literal, @secret}}

    permissions = [
      %Permission{
        role: role,
        table: @posts,
        operation: :select,
        columns: ["id", "title"],
        filter:
          {:and,
           [
             {:or, [owned, {:not, title}]},
             {:relationship, "author", owned},
             {:exists, @users, owned}
           ]},
        limit: 10,
        root_fields: [:select, :select_by_pk]
      },
      %Permission{
        role: role,
        table: @posts,
        operation: :update,
        columns: ["title"],
        filter: owned,
        check: owned,
        presets: %{"org_id" => {:session, session}, "title" => {:literal, @secret}}
      }
    ]

    author = %Relationship{
      name: "author",
      kind: :object,
      target: @users,
      mapping: [{"author_id", "id"}, {"org_id", "org_id"}]
    }

    %Snapshot{
      version: 1,
      roles: roles,
      tables: %{
        @posts => %Table{schema: "public", name: "posts", relationships: %{"author" => author}},
        @users => %Table{schema: "public", name: "users"}
      },
      functions: %{@search => MapSet.new([role])},
      permissions: Map.new(permissions, &{{&1.role, &1.table, &1.operation}, &1})
    }
  end

  # `snapshot` with one field of a reader permission on posts replaced.
  defp change(snapshot, field) when field in [:check, :presets, :backend_only],
    do: update(snapshot, :update, field)

  defp change(snapshot, field), do: update(snapshot, :select, field)

  defp update(snapshot, operation, field),
    do: put_permission(snapshot, operation, [{field, changed(field)}])

  defp put_permission(snapshot, operation, changes) do
    key = Enum.find(Map.keys(snapshot.permissions), &(elem(&1, 2) == operation))
    update_in(snapshot.permissions[key], &struct!(&1, changes))
  end

  defp changed(:columns), do: ["id", "body"]
  defp changed(:filter), do: {:and, []}
  defp changed(:check), do: {:compare, "org_id", :eq, {:literal, @secret}}
  defp changed(:presets), do: %{"title" => {:literal, @secret}}
  defp changed(:limit), do: nil
  defp changed(:allow_aggregations), do: true
  defp changed(:root_fields), do: :all
  defp changed(:backend_only), do: true

  defp put_diagnostics(snapshot, diagnostics), do: %{snapshot | diagnostics: diagnostics}

  defp put_relationship(snapshot, changes),
    do: update_in(snapshot.tables[@posts].relationships["author"], &struct!(&1, changes))

  defp delete_table(snapshot, ref), do: update_in(snapshot.tables, &Map.delete(&1, ref))

  defp differences(hasura, native, opts \\ []),
    do: Compare.snapshots(hasura, native, opts).differences

  test "equal rules under different role keys and session spellings are clean" do
    report = Compare.snapshots(hasura(), native(), [])
    assert report.differences == []
    assert report.counts == %{roles: 1, tables: 2, functions: 1, permissions: 2}
  end

  for field <-
        ~w(columns filter check presets limit allow_aggregations root_fields backend_only)a do
    test "one change to #{field} is reported with the role, table and operation" do
      operation =
        if unquote(field) in [:check, :presets, :backend_only], do: :update, else: :select

      for {hasura, native} <- [
            {hasura(), change(native(), unquote(field))},
            {change(hasura(), unquote(field)), native()}
          ] do
        report = Compare.snapshots(hasura, native, [])

        assert [
                 %Difference{
                   kind: :permission,
                   side: :both,
                   role: "reader",
                   table: {"public", "posts"},
                   operation: ^operation,
                   field: unquote(field)
                 }
               ] = report.differences
      end
    end
  end

  test "every permission field is compared, or is an address or derived" do
    fields = %Permission{role: nil, table: nil, operation: nil} |> Map.from_struct() |> Map.keys()

    assert Enum.sort(fields -- @not_compared) ==
             Enum.sort(
               ~w(columns filter check presets limit allow_aggregations root_fields backend_only)a
             )
  end

  test "a session variable and a literal holding its name differ" do
    literal = {:compare, "org_id", :eq, {:literal, "x-hasura-org-id"}}
    session = {:compare, "org_id", :eq, {:session, "x-hasura-org-id"}}
    other = {:compare, "org_id", :eq, {:session, "x-authzura-user-id"}}

    for changed <- [literal, other] do
      assert [%Difference{field: :filter}] =
               differences(
                 put_permission(hasura(), :update, filter: session),
                 put_permission(native(), :update, filter: changed)
               )
    end
  end

  for {left, right} <- [{1, 1.0}, {99_999_999_999_999_991_611_392, 1.0e23}] do
    test "the numbers #{left} and #{right} differ in a filter, a check and a preset" do
      tree = fn number ->
        literal = {:literal, %{"a" => [number]}}
        {:and, [{:not, {:relationship, "author", {:compare, "meta", :contains, literal}}}]}
      end

      for {operation, field, build} <- [
            {:select, :filter, tree},
            {:update, :check, tree},
            {:update, :presets, &%{"meta" => {:literal, %{"a" => [&1]}}}}
          ] do
        hasura = put_permission(hasura(), operation, [{field, build.(unquote(left))}])
        same = put_permission(native(), operation, [{field, build.(unquote(left))}])
        other = put_permission(native(), operation, [{field, build.(unquote(right))}])

        assert differences(hasura, same) == []

        assert [%Difference{kind: :permission, operation: ^operation, field: ^field}] =
                 differences(hasura, other)
      end
    end
  end

  describe "Decimal literals" do
    # The fields that differ when one store holds `left` and the other `right`,
    # alone and in a list, in a filter, a check and a preset.
    defp decimal_fields(left, right) do
      put = fn snapshot, number ->
        tree = {:not, {:compare, "price", :in, {:literal, [number, Decimal.new(5)]}}}

        snapshot
        |> put_permission(:select, filter: {:relationship, "author", tree})
        |> put_permission(:update,
          check: tree,
          presets: %{"price" => {:literal, number}}
        )
      end

      hasura() |> put.(left) |> differences(put.(native(), right)) |> Enum.map(& &1.field)
    end

    test "two forms of one value are equal" do
      for {left, right} <- [
            {%Decimal{coef: 1, exp: 3}, %Decimal{coef: 1000, exp: 0}},
            {Decimal.new("10.250"), Decimal.new("10.25")},
            {Decimal.new("0.00"), Decimal.new("0")}
          ] do
        assert decimal_fields(left, right) == []
        assert decimal_fields(right, left) == []
      end
    end

    test "different values differ, also beyond the precision of the Decimal context" do
      long = Integer.pow(10, 60) + 1

      for {left, right} <- [
            {Decimal.new("1000"), Decimal.new("1001")},
            {Decimal.new("1"), Decimal.new("-1")},
            {Decimal.new(long), Decimal.new(long + 1)},
            {Decimal.new(long * 10), Decimal.new((long + 1) * 10)},
            {Decimal.new("1"), 1}
          ] do
        assert decimal_fields(left, right) == [:filter, :check, :presets]
      end
    end
  end

  test "equal dates are equal, and negative zero differs from zero" do
    literal = &[filter: {:compare, "at", :eq, {:literal, &1}}]

    compare = fn left, right ->
      differences(
        put_permission(hasura(), :select, literal.(left)),
        put_permission(native(), :select, literal.(right))
      )
    end

    assert compare.(~D[2024-02-29], ~D[2024-02-29]) == []
    assert [%Difference{field: :filter}] = compare.(~D[2024-02-29], ~D[2024-03-01])
    assert [%Difference{field: :filter}] = compare.(-0.0, +0.0)
  end

  test "a change at any depth of a filter is reported" do
    deep = fn column ->
      leaf = {:compare, column, :eq, {:session, "x-hasura-org-id"}}
      {:or, [{:not, {:exists, @users, {:relationship, "author", {:and, [leaf]}}}}]}
    end

    assert [%Difference{field: :filter, operation: :select}] =
             differences(
               put_permission(hasura(), :select, filter: deep.("org_id")),
               put_permission(native(), :select, filter: deep.("id"))
             )
  end

  test "columns compare as a set and name the columns on each side" do
    reordered = put_permission(native(), :select, columns: ["title", "id", "id"])
    assert differences(hasura(), reordered) == []

    assert [%Difference{field: :columns, detail: detail}] =
             differences(hasura(), change(native(), :columns))

    assert detail == %{only_hasura: ["title"], only_native: ["body"]}
  end

  test "root_fields compare as a set, and [] differs from :all" do
    reordered = put_permission(native(), :select, root_fields: [:select_by_pk, :select])
    assert differences(hasura(), reordered) == []

    none = put_permission(hasura(), :select, root_fields: [])
    all = put_permission(native(), :select, root_fields: :all)
    assert [%Difference{field: :root_fields, detail: nil}] = differences(none, all)
  end

  test "a tracked table with no grant and no columns read, held by one side only, is reported" do
    bare = {"public", "bare"}
    tables = [@posts, @users]

    for {side, declared} <- [
          hasura: %{hasura: %{tables: [bare | tables]}, native: %{tables: tables}},
          native: %{hasura: %{tables: tables}, native: %{tables: [bare | tables]}}
        ] do
      assert [%Difference{kind: :table, side: ^side, table: ^bare, detail: nil}] =
               differences(hasura(), native(), declared: declared)
    end
  end

  test "a deny diagnostic with no permission record (a relationship, a function) is a :denied difference" do
    relationship = %Diagnostic{
      severity: :deny,
      table: @posts,
      path: ["object_relationships", "editor"],
      reason: :no_foreign_key
    }

    function = %Diagnostic{severity: :deny, function: @search, reason: :duplicate_function}
    denied = put_diagnostics(hasura(), [relationship, function])

    assert [
             %Difference{
               kind: :denied,
               side: :hasura,
               table: @posts,
               relationship: "editor",
               detail: :no_foreign_key
             },
             %Difference{
               kind: :denied,
               side: :hasura,
               function: @search,
               detail: :duplicate_function
             }
           ] = denied |> differences(native()) |> Enum.sort_by(& &1.detail, :desc)
  end

  test "a write that Hasura denies as a warning is a :denied difference, and :accept_warnings cannot accept it" do
    reason = {:unsupported, :validate_input}

    warning = %Diagnostic{
      severity: :warning,
      role: "reader",
      table: @posts,
      operation: :update,
      path: ["validate_input"],
      reason: reason
    }

    denied =
      hasura()
      |> put_permission(:update, status: {:denied, [warning]})
      |> put_diagnostics([warning])

    report = Compare.snapshots(denied, native(), accept_warnings: [reason])
    assert report.accepted_warnings == []

    assert [
             %Difference{
               kind: :denied,
               side: :hasura,
               role: "reader",
               table: @posts,
               operation: :update,
               detail: :validate_input
             }
           ] = report.differences
  end

  test "a malformed write grant, which leaves no permission, is a :denied difference" do
    warning = %Diagnostic{
      severity: :warning,
      table: @posts,
      operation: :insert,
      reason: :invalid_permission
    }

    report =
      Compare.snapshots(put_diagnostics(hasura(), [warning]), native(),
        accept_warnings: [:invalid_permission]
      )

    assert [%Difference{kind: :denied, operation: :insert, detail: :invalid_permission}] =
             report.differences
  end

  describe "held by one side only" do
    test "a role is reported with its side" do
      extra = put_in(native().roles["other-id"], %{name: "extra", system?: true})

      assert [%Difference{kind: :role, side: :native, role: "extra"}] =
               differences(hasura(), extra)

      granted = update_in(hasura().functions[@search], &MapSet.put(&1, "extra"))
      found = differences(granted, native())
      assert %Difference{kind: :role, side: :hasura, role: "extra"} in found

      assert %Difference{
               kind: :function_grant,
               side: :hasura,
               function: @search,
               role: "extra"
             } in found

      assert Enum.count(found) == 2
    end

    test "a table is reported with its side" do
      extra = put_in(hasura().tables[{"a", "b"}], %Table{schema: "a", name: "b"})

      assert [%Difference{kind: :table, side: :hasura, table: {"a", "b"}}] =
               differences(extra, native())
    end

    test "a relationship is reported with its side" do
      without = put_in(hasura().tables[@posts].relationships, %{})

      assert [
               %Difference{
                 kind: :relationship,
                 side: :native,
                 table: @posts,
                 relationship: "author"
               }
             ] = differences(without, native())
    end

    test "a function and a grant are reported with their side" do
      extra = put_in(native().functions[{"public", "f"}], MapSet.new())

      assert [%Difference{kind: :function, side: :native, function: {"public", "f"}}] =
               differences(hasura(), extra)

      revoked = put_in(native().functions[@search], MapSet.new())

      assert [
               %Difference{
                 kind: :function_grant,
                 side: :hasura,
                 function: @search,
                 role: "reader"
               }
             ] = differences(hasura(), revoked)
    end

    test "a permission is reported with its side" do
      without =
        update_in(hasura().permissions, &Map.delete(&1, {"reader", @posts, :update}))

      assert [
               %Difference{
                 kind: :permission,
                 side: :native,
                 role: "reader",
                 table: @posts,
                 operation: :update,
                 field: nil
               }
             ] = differences(without, native())
    end
  end

  test "a table, function or relationship both stores declare and the database lacks is reported, side :both, detail :missing" do
    refs = %{tables: [@posts, @users], relationships: [{@posts, "author"}]}
    opts = [declared: %{hasura: refs, native: refs}, existing_functions: MapSet.new()]

    assert [
             %Difference{kind: :table, side: :both, table: @posts, detail: :missing},
             %Difference{
               kind: :relationship,
               side: :both,
               table: @posts,
               relationship: "author",
               detail: :missing
             },
             %Difference{kind: :function, side: :both, function: @search, detail: :missing}
           ] = differences(delete_table(hasura(), @posts), delete_table(native(), @posts), opts)
  end

  test "an existing function is not reported, and no existence check runs without the option" do
    assert differences(hasura(), native(), existing_functions: MapSet.new([@search])) == []
    assert differences(hasura(), native()) == []
  end

  test "an object both stores declare and one side resolves is reported" do
    refs = %{tables: [@posts, @users], relationships: [{@posts, "author"}]}
    unresolved = put_in(hasura().tables[@posts].relationships, %{})

    assert [%Difference{kind: :relationship, side: :native, relationship: "author"}] =
             differences(unresolved, native(), declared: %{hasura: refs, native: refs})
  end

  test "relationships compare the resolved target table and the paired column mapping, not the name alone" do
    reordered =
      put_relationship(native(), mapping: [{"org_id", "org_id"}, {"author_id", "id"}])

    assert differences(hasura(), reordered) == []

    for {field, changes} <- [
          kind: [kind: :array],
          target: [target: @posts],
          mapping: [mapping: [{"author_id", "org_id"}, {"org_id", "id"}]]
        ] do
      assert [
               %Difference{
                 kind: :relationship,
                 side: :both,
                 table: @posts,
                 relationship: "author",
                 field: ^field
               }
             ] = differences(hasura(), put_relationship(native(), changes))
    end
  end

  test "a denied permission on either side is a :denied difference, also when both sides deny it" do
    reason = {:invalid_literal, @secret}

    deny = fn snapshot, role ->
      diagnostic = %Diagnostic{
        severity: :deny,
        role: role,
        table: @posts,
        operation: :select,
        path: ["filter", "title"],
        reason: reason
      }

      snapshot
      |> put_permission(:select, status: {:denied, [diagnostic]})
      |> put_diagnostics([diagnostic])
    end

    expected = fn side ->
      %Difference{
        kind: :denied,
        side: side,
        role: "reader",
        table: @posts,
        operation: :select,
        field: :filter,
        detail: :invalid_literal
      }
    end

    denied = {deny.(hasura(), "reader"), deny.(native(), @reader)}
    assert differences(elem(denied, 0), native()) == [expected.(:hasura)]
    assert differences(hasura(), elem(denied, 1)) == [expected.(:native)]

    assert differences(elem(denied, 0), elem(denied, 1)) == [
             expected.(:hasura),
             expected.(:native)
           ]
  end

  test "a denied permission with no diagnostic is still a :denied difference" do
    denied = put_permission(native(), :select, status: {:denied, []})

    assert [%Difference{kind: :denied, side: :native, role: "reader", operation: :select}] =
             differences(hasura(), denied)
  end

  test "a warning is a :warning difference unless its reason is in :accept_warnings, and then it is in accepted_warnings" do
    warning = %Diagnostic{
      severity: :warning,
      role: "reader",
      table: @posts,
      operation: :select,
      path: ["computed_fields"],
      reason: @computed
    }

    warned = put_diagnostics(hasura(), [warning])
    report = Compare.snapshots(warned, native(), [])
    assert report.accepted_warnings == []

    assert [%Difference{kind: :warning, side: :hasura, role: "reader", detail: :computed_fields}] =
             report.differences

    for accept <- [@computed, :computed_fields] do
      accepted = Compare.snapshots(warned, native(), accept_warnings: [accept])
      assert accepted.differences == []
      assert accepted.accepted_warnings == [warning]
    end

    for other <- [{:unsupported, :other}, :other, :unsupported],
        do: refute(differences(warned, native(), accept_warnings: [other]) == [])
  end

  test ":accept_warnings takes the bounded kind of a reason, for every reason of that kind" do
    warnings =
      for name <- ["author", "editor"] do
        %Diagnostic{
          severity: :warning,
          table: @posts,
          path: [name],
          reason: {:unsupported_key_kind, name, "jsonb"}
        }
      end

    warned = put_diagnostics(hasura(), warnings)
    accepted = Compare.snapshots(warned, native(), accept_warnings: [:unsupported_key_kind])
    assert accepted.differences == []
    assert accepted.accepted_warnings == warnings
    refute differences(warned, native(), accept_warnings: [:unsupported]) == []
  end

  test "a kind never accepts a denied read or a denied write" do
    for {operation, severity} <- [select: :deny, update: :warning] do
      found = %Diagnostic{
        severity: severity,
        role: "reader",
        table: @posts,
        operation: operation,
        reason: {:unsupported, :validate_input}
      }

      denied =
        hasura()
        |> put_permission(operation, status: {:denied, [found]})
        |> put_diagnostics([found])

      report = Compare.snapshots(denied, native(), accept_warnings: [:validate_input])
      assert [%Difference{kind: :denied, operation: ^operation}] = report.differences
      assert report.accepted_warnings == []
    end
  end

  test "a deny whose reason is in :accept_warnings is not accepted" do
    deny = %Diagnostic{severity: :deny, role: "reader", reason: @computed}

    report =
      Compare.snapshots(put_diagnostics(hasura(), [deny]), native(), accept_warnings: [@computed])

    assert [%Difference{kind: :denied}] = report.differences
    assert report.accepted_warnings == []
  end

  test "no difference carries a filter, a literal or a session value" do
    diagnostic = %Diagnostic{
      severity: :deny,
      role: @reader,
      table: @posts,
      operation: :select,
      path: ["filter", @secret],
      reason: {:invalid_literal, @secret}
    }

    native =
      ~w(columns filter check presets limit allow_aggregations root_fields backend_only)a
      |> Enum.reduce(native(), &change(&2, &1))
      |> put_diagnostics([diagnostic, %{diagnostic | severity: :warning, reason: @secret}])

    found = differences(hasura(), native)
    assert Enum.count(found) == 10
    text = inspect(found, limit: :infinity) <> Enum.map_join(found, "\n", &Compare.line/1)

    for hidden <- [@secret, "x-hasura", "x-authzura", "org-id", ":compare"],
        do: refute(text =~ hidden)
  end

  test "line/1 prints one line for each kind of difference" do
    posts = %Difference{table: @posts, role: "reader", operation: :select}

    for {difference, line} <- [
          {%{posts | kind: :permission, side: :both, field: :filter},
           "permission public.posts select reader filter: differs"},
          {%{
             posts
             | kind: :permission,
               side: :both,
               field: :columns,
               detail: %{only_hasura: ["a", "b"], only_native: []}
           }, "permission public.posts select reader columns: differs, only in hasura: a, b"},
          {%{
             posts
             | kind: :permission,
               side: :both,
               field: :columns,
               detail: %{only_hasura: ["a"], only_native: ["c"]}
           },
           "permission public.posts select reader columns: differs, only in hasura: a, only in native: c"},
          {%{posts | kind: :permission, side: :native},
           "permission public.posts select reader: only in native"},
          {%{posts | kind: :denied, side: :hasura, field: :filter, detail: :unknown_field},
           "denied public.posts select reader filter: hasura, :unknown_field"},
          {%{posts | kind: :denied, side: :native}, "denied public.posts select reader: native"},
          {%{posts | kind: :warning, side: :hasura, detail: :computed_fields},
           "warning public.posts select reader: hasura, :computed_fields"},
          {%Difference{kind: :role, side: :native, role: "extra"}, "role extra: only in native"},
          {%Difference{kind: :table, side: :both, table: @posts, detail: :missing},
           "table public.posts: missing from the database"},
          {%Difference{
             kind: :relationship,
             side: :both,
             table: @posts,
             relationship: "author",
             field: :mapping
           }, "relationship public.posts author mapping: differs"},
          {%Difference{kind: :function_grant, side: :hasura, function: @search, role: "reader"},
           "function_grant fn:public.search_posts reader: only in hasura"}
        ] do
      assert Compare.line(difference) == line
    end
  end
end
