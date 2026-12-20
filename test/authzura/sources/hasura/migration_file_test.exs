defmodule Authzura.Sources.Hasura.MigrationFileTest do
  use ExUnit.Case, async: true

  alias Authzura.MigrationValues, as: V
  alias Authzura.Sources.Hasura.MigrationFile
  alias Authzura.Sources.Hasura.Transition.Baseline

  @steps Baseline.steps(V.stored())

  defp text(kind, steps \\ @steps, opts \\ []), do: MigrationFile.body(steps, kind, opts)

  # The list passed to the helper `name`, evaluated.
  defp literal(source, name) do
    {_ast, found} =
      source
      |> Code.string_to_quoted!()
      |> Macro.prewalk(nil, fn
        {^name, _meta, [steps]} = node, nil -> {node, steps}
        node, acc -> {node, acc}
      end)

    {value, _binding} = Code.eval_quoted(found)
    value
  end

  # The body as the formatter writes it into the migration file.
  defp formatted(source), do: source |> Code.format_string!() |> IO.iodata_to_binary()

  describe "body/3 for a baseline" do
    test "imports the helpers and calls baseline/1 in change/0" do
      source = text(:baseline)

      assert source =~ ~r/\Aimport Authzura.Migration\n/
      assert source =~ "def change do"
      assert source =~ "baseline(["
      refute source =~ "defmodule"
      refute source =~ "use Ecto.Migration"
    end

    test "emits string-keyed map literals and :absent" do
      source = text(:baseline)

      assert source =~ ~s(%{"columns" =>)
      assert source =~ "from: :absent"
      refute source =~ "%{columns:"
    end

    test "round-trips every step through the literal, formatted or not" do
      assert literal(text(:baseline), :baseline) == @steps
      assert literal(formatted(text(:baseline)), :baseline) == @steps
    end

    test "is deterministic, with map keys sorted" do
      assert text(:baseline) == text(:baseline)

      steps = [{{:source, "default"}, from: :absent, to: %{"b" => 1, "a" => 2, "c" => 3}}]
      source = text(:baseline, steps)
      assert source =~ ~s(%{"a" => 2, "b" => 1, "c" => 3})
    end

    test "renders integer lists element by element" do
      steps = [{{:source, "default"}, from: :absent, to: %{"codes" => [104, 105], "n" => 7}}]
      source = text(:baseline, steps)

      assert source =~ "[104, 105]"
      refute source =~ "~c"
      assert literal(source, :baseline) == steps
    end

    test "round-trips tricky values exactly" do
      to = %{
        "quote" => ~s(say "hi"),
        "backslash" => "a\\b",
        "newline" => "line one\nline two",
        "interpolation" => "\#{System.halt()}",
        "unicode" => "café ✓",
        "empty" => "",
        "nil" => nil,
        "integer" => 1,
        "float" => 1.0,
        "negative" => -2.5,
        "boolean" => false,
        "nested" => %{"list" => [%{}, [], [104, 105], "x"]},
        "big" => String.duplicate("long ", 400)
      }

      steps = [{{:source, "default"}, from: :absent, to: to}]
      source = text(:baseline, steps)

      assert [{_address, opts}] = literal(source, :baseline)
      assert opts[:to] == to
      assert is_float(opts[:to]["float"]) and is_integer(opts[:to]["integer"])
      assert Map.has_key?(opts[:to], "nil")
      refute Map.has_key?(opts[:to], "absent")
      assert literal(formatted(source), :baseline) == steps
      refute source =~ "..."
    end

    test "keeps a function permission position" do
      steps = [
        {{:function_permission, "default", {"public", "f"}, "a"}, from: :absent, to: %{}, at: 1}
      ]

      assert literal(text(:baseline, steps), :baseline) == steps
    end
  end

  describe "body/3 for a change" do
    @change [
      {{:permission, "default", {"public", "articles"}, :select, "user"},
       from: %{"permission" => %{"columns" => ["id"], "filter" => %{}}},
       to: %{"permission" => %{"columns" => ["id", "title"], "filter" => %{}}}}
    ]

    test "calls transition/1" do
      source = text(:change, @change)

      assert source =~ "import Authzura.Migration"
      assert source =~ "transition(["
      refute source =~ "baseline("
      assert literal(source, :transition) == @change
    end

    test "writes one more line after the call, inside change/0" do
      opts = [helpers: :native, source: [prefix: "policy"], then: "check(a: 1)"]
      source = text(:change, @change, opts)

      assert {:__block__, _, [_use, {:def, _, [_head, [do: body]]}]} =
               Code.string_to_quoted!(source)

      assert {:__block__, _, [{:transition, _, [_steps, [prefix: "policy"]]}, check]} = body
      assert {:check, _, [[a: 1]]} = check
      assert formatted(source) =~ ~r/\n  check\(a: 1\)\nend\z/
    end

    test "puts a comment above change/0" do
      source = text(:change, @change, comment: "Fill in to:.")

      assert source =~ ~r/^# Fill in to:\.\ndef change do/m
      assert literal(source, :transition) == @change
      assert literal(formatted(source), :transition) == @change
    end

    test "comments every line of a multi-line comment" do
      comment = "first line\nsecond line\r\nthird line\n"
      source = text(:change, @change, comment: comment)

      assert source =~ "# first line\n# second line\n# third line\n# \ndef change do"
      assert literal(source, :transition) == @change
    end

    test "renders an empty transition to fill in" do
      source = text(:change, [])

      assert source =~ "transition([])"
      assert literal(formatted(source), :transition) == []
    end
  end
end
