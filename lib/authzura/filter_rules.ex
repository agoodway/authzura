defmodule Authzura.FilterRules do
  @moduledoc "Shared AST accounting, operand validation and input bounds for filter parsers."

  alias Authzura.AST
  alias Authzura.Model.Column

  @doc "Bounds for caller input and tenant-authored expressions."
  def input_limits, do: %{binding_depth: 0, syntactic_depth: 8, nodes: 100}
  @doc "Bounds for developer-authored expressions."
  def permission_limits, do: %{binding_depth: 15, syntactic_depth: 32, nodes: 1000}

  @doc "Normalizes a native variable name to the session key used by the compiler."
  def session_name(name) when is_binary(name) do
    case String.downcase(name) do
      "x-authzura-" <> suffix -> "x-hasura-" <> suffix
      "x-hasura-" <> _ = folded -> folded
      bare -> "x-hasura-" <> bare
    end
  end

  @like_ops AST.like_ops()
  @pattern_ops AST.pattern_ops()
  # Every operator whose pattern becomes a Postgres regular expression:
  # SIMILAR TO too, where `\"...\"` makes a capturing group.
  @regex_ops @pattern_ops -- @like_ops
  # An unescaped backslash (after an even run of them) followed by 1-9.
  @backreference ~r/(?<!\\)(?:\\\\)*\\[1-9]/
  @max_pattern_bytes 1024

  @doc "Operators evaluated as regular expressions by Postgres."
  def regex_ops, do: @regex_ops

  @doc "Returns the built value or all errors in traversal order."
  def result({ast, %{errors: []}}), do: {:ok, ast}
  def result({_ast, %{errors: errors}}), do: {:error, Enum.reverse(errors)}

  # Untrusted patterns are bounded, and a LIKE pattern Postgres would reject
  # (a trailing escape) is refused before any SQL runs.
  @doc "Checks the length and safety of an untrusted pattern literal."
  def pattern(op, {:literal, value}, :input)
      when op in @pattern_ops and is_binary(value) and byte_size(value) > @max_pattern_bytes,
      do: {:error, {:invalid_literal, :pattern_too_long}}

  def pattern(op, {:literal, value}, :input) when op in @like_ops and is_binary(value) do
    escapes = byte_size(value) - byte_size(String.trim_trailing(value, "\\"))
    escaped_tail(rem(escapes, 2))
  end

  def pattern(op, {:literal, value}, :input) when op in @regex_ops and is_binary(value),
    do: @backreference |> Regex.match?(value) |> backreference()

  def pattern(_op, _operand, _mode), do: :ok

  defp escaped_tail(1), do: {:error, {:invalid_literal, :trailing_escape}}
  defp escaped_tail(0), do: :ok

  defp backreference(true), do: {:error, {:invalid_literal, :backreference}}
  defp backreference(false), do: :ok

  @doc "Maps an unsupported adapter signature to the original operator key."
  def supported({:ok, signature}, _key), do: {:ok, signature}
  def supported(:unsupported, key), do: {:error, {:unknown_operator, key}}

  @doc "Checks the operator against the column type before casting its operand."
  def check_lhs(adapter, lhs, %Column{pg_type: pg_type} = column, key),
    do: lhs |> adapter.lhs_compatible?(column) |> lhs_fits(key, pg_type)

  defp lhs_fits(true, _key, _pg_type), do: :ok
  defp lhs_fits(false, key, pg_type), do: {:error, {:operator_type_mismatch, key, pg_type}}

  @doc "Casts a literal through the adapter and leaves session references for execution."
  def cast({:session, _name} = operand, _rhs, _column, _adapter, _mode), do: {:ok, operand}

  def cast(operand, rhs, column, adapter, mode) do
    case adapter.cast_value(operand, rhs, column, mode) do
      {:ok, value} -> {:ok, {:literal, value}}
      {:error, reason} -> {:error, {:invalid_literal, reason}}
    end
  end

  @doc "Charges one node and records operand errors at the operator path."
  def comparison(at, state, compare) do
    node(at, state, fn _child, state ->
      case compare.() do
        {:ok, ast} -> {ast, state}
        {:error, reason} -> {nil, add_error(state, at, reason)}
      end
    end)
  end

  # Node accounting. Every AST node (or node the input would produce) is
  # counted and depth-checked before its children are read.

  @doc "Checks node and depth limits before calling the child builder."
  def node(_at, %{halted?: true} = state, _build), do: {nil, state}

  def node(
        %{depth: depth, binding: binding} = at,
        %{
          nodes: nodes,
          limits: %{nodes: max_nodes, syntactic_depth: max_depth, binding_depth: max_binding}
        } = state,
        build
      ) do
    count = nodes + 1
    state = %{state | nodes: count}

    cond do
      count > max_nodes ->
        {nil, %{add_error(state, at, :too_large) | halted?: true}}

      depth > max_depth or binding > max_binding ->
        {nil, add_error(state, at, :too_deep)}

      true ->
        build.(%{at | depth: depth + 1}, state)
    end
  end

  @doc "Counts an invalid node and records its error."
  def fail(at, state, reason),
    do: node(at, state, fn _child, state -> {nil, add_error(state, at, reason)} end)

  @doc "Visits siblings until the parser reaches its node limit."
  def collect(entries, state, parse) do
    {asts, state} =
      Enum.reduce_while(entries, {[], state}, fn entry, {asts, state} ->
        {ast, state} = parse.(entry, state)
        {continue(state), {[ast | asts], state}}
      end)

    {Enum.reverse(asts), state}
  end

  defp continue(%{halted?: true}), do: :halt
  defp continue(_state), do: :cont

  @doc "Wraps parsed children in a logical operator."
  def wrap({child, state}, :not), do: {{:not, child}, state}
  def wrap({children, state}, op), do: {{op, children}, state}

  # Paths are strings; a non-string key (possible only in Elixir-built
  # input) is shown inspected.
  @doc "Returns a string path component."
  def segment(key) when is_binary(key), do: key
  def segment(key), do: inspect(key)

  @doc "Extends the reversed path for a child."
  def push(%{rpath: rpath} = at, segment), do: %{at | rpath: [segment | rpath]}

  @doc "Counts a relationship or exists binding."
  def bind(%{binding: binding} = at), do: %{at | binding: binding + 1}

  @doc "Records a failure at the current document path."
  def add_error(%{errors: errors} = state, %{rpath: rpath}, reason),
    do: %{state | errors: [{Enum.reverse(rpath), reason} | errors]}

  @max_list 10_000
  @max_patterns 16
  @list_ops [:in, :nin, :has_keys_any, :has_keys_all]
  @doc "Checks the input pattern count limit."
  def too_many_patterns?(ast), do: patterns(ast) > @max_patterns
  @doc "Counts pattern comparisons in an expression."
  def patterns(ast), do: ast |> AST.comparisons() |> Enum.count(&pattern?/1)

  defp pattern?({:compare, _column, op, _value}), do: op in @pattern_ops

  @doc "Checks list size before casting elements or binding session values."
  def check_list(op, {:literal, list}) when op in @list_ops and is_list(list) do
    if Enum.count_until(list, @max_list + 1) > @max_list,
      do: {:error, {:too_many, :list}},
      else: :ok
  end

  def check_list(_op, _value), do: :ok

  @doc "Checks all list-valued operands against the input cap."
  def long_list?(ast) do
    Enum.any?(AST.comparisons(ast), fn {:compare, _, op, operand} ->
      check_list(op, operand) != :ok
    end)
  end
end
