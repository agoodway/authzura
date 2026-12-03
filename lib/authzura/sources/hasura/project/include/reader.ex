defmodule Authzura.Sources.Hasura.Project.Include.Reader do
  @moduledoc false

  # Parses one YAML document with `yaml_elixir`'s mapping, working around a
  # yamerl anchor-ordering defect.
  #
  # yamerl's parser holds an anchor back and emits it just before the next
  # scalar, or before the next collection start on a later line. An anchor
  # written before an inline flow collection (`&cols [id, name]`,
  # `&opts {a: 1}`) therefore reaches the constructor after the collection
  # start (and after any nested starts, entries, keys or ends that follow it),
  # so the constructor attaches it to the wrong node. Plain
  # `YamlElixir.read_from_string/2` has the same defect.
  #
  # This reader wraps the parser's token function. From each flow collection
  # start it holds tokens until the next scalar or the end of the stream. When
  # an anchor arrives, it goes immediately before the first held collection
  # start written after it, which is the node it was written on. Tokens are
  # compared by position. An anchor that cannot be placed that way is refused
  # with `{:error, :anchor_placement}` rather than attached to the wrong node:
  #
  #   * an anchor that arrives after a token written later than it, outside a
  #     held run (for example `k: &a` on an empty value followed by `j: 1`);
  #   * an anchor written before an alias in a held run;
  #   * a held run that reaches the end of the stream with an alias after a
  #     flow collection start, when an `&` appears in the text from the last
  #     delivered token onward (yamerl drops an anchor that no scalar follows,
  #     so the alias may name a lost anchor).
  #
  # The rewrite relies on yamerl 0.10.0 (`yaml_elixir` requires `~> 0.10`):
  # every token is a tuple `{name, line, column, ...}`, with
  # `{:yamerl_anchor, line, column, name}`, `{:yamerl_alias, line, column, name}`,
  # `{:yamerl_scalar, line, column, tag, style, substyle, text}` and
  # `{:yamerl_collection_start, line, column, tag, style, kind}`; the
  # constructor's token function returns `{:ok, fun}` or `ok`. The test suite
  # asserts these shapes, and `start/0` refuses any yamerl other than 0.10.x
  # rather than risk attaching anchors to the wrong node.
  #
  # An alias shares its anchor's node, so a small text can name an
  # exponentially large value. The constructed document is counted node by
  # node, each alias counted in full, against a budget before it is mapped;
  # past the budget the document is refused with `{:error, :too_large}`.
  #
  # The constructor and node mapping are yamerl's and `yaml_elixir`'s own.

  alias Authzura.Sources.Hasura.Project.Include.Tag

  # yaml_elixir (and with it yamerl) is an optional dependency.
  @compile {:no_warn_undefined,
            [YamlElixir.Mapper, YamlElixir.ParsingError, :yamerl_constr, :yamerl_parser]}

  @yamerl_options [
    detailed_constr: true,
    str_node_as_binary: true,
    keep_duplicate_keys: true,
    node_mods: [Tag]
  ]

  @typedoc "Why `read_string/2` refused a text."
  @type reason ::
          :merge_key
          | :key_prefix
          | :include_tag
          | :anchor_placement
          | :too_large
          | Exception.t()

  @doc """
  Starts yamerl and checks its version; call once before `read_string/2`.
  Returns `{:error, {:unsupported_yamerl, vsn}}` when the loaded yamerl is
  not 0.10.x, whose token shapes the anchor rewrite relies on.
  """
  @spec start() :: :ok | {:error, {:unsupported_yamerl, String.t()}}
  def start do
    {:ok, _apps} = Application.ensure_all_started(:yamerl)
    :yamerl |> Application.spec(:vsn) |> to_string() |> check_yamerl_vsn()
  end

  @doc false
  @spec check_yamerl_vsn(String.t()) :: :ok | {:error, {:unsupported_yamerl, String.t()}}
  def check_yamerl_vsn("0.10." <> _patch), do: :ok
  def check_yamerl_vsn(vsn), do: {:error, {:unsupported_yamerl, vsn}}

  @doc """
  Parses the first YAML document in `text`, as yaml.v3's `Unmarshal` does,
  counting at most `budget` nodes. Expects `start/0` to have succeeded.

  Every document in `text` is parsed, so a malformed later document refuses
  the text even though only the first is returned.

  Returns `{:ok, value, nodes}` with the number of nodes counted
  (`{:ok, nil, 0}` when `text` holds no document, for example only
  comments), or `{:error, reason}`: a parsing error, `:merge_key` when a
  mapping key is the plain scalar `<<`, `:key_prefix` for any other mapping
  key starting with `<<`, `:include_tag` when `!include` tags a collection,
  `:anchor_placement` for an anchor yamerl would attach to the wrong node,
  or `:too_large` when the document, aliases expanded, exceeds `budget`
  nodes.
  """
  @spec read_string(String.t(), non_neg_integer()) ::
          {:ok, term(), non_neg_integer()} | {:error, reason()}
  def read_string(text, budget) when is_binary(text) and is_integer(budget) do
    parser = :yamerl_constr.new(:string, @yamerl_options)
    inner = :yamerl_parser.get_token_fun(parser)
    state = %{held: [], last: {0, 0}, prev: {1, 1}, text: text}
    fun = refuse_merge_keys(token_fun(inner, state), false)
    parser = :yamerl_parser.set_token_fun(parser, fun)

    case :yamerl_constr.next_chunk(parser, text, true) do
      [] ->
        {:ok, nil, 0}

      [document | _rest] ->
        nodes = budget - count(document, budget)
        {:ok, YamlElixir.Mapper.process(document, []), nodes}
    end
  catch
    :merge_key -> {:error, :merge_key}
    :key_prefix -> {:error, :key_prefix}
    :include_tag_requires_scalar -> {:error, :include_tag}
    :anchor_placement -> {:error, :anchor_placement}
    :too_large -> {:error, :too_large}
    {:yamerl_exception, [error | _]} -> {:error, YamlElixir.ParsingError.from_yamerl(error)}
  end

  # Counts the nodes of a constructed document against `budget`, returning
  # what is left. A shared (aliased) node is counted at every use, so the
  # walk stops as soon as the budget runs out, however large the expansion.
  defp count(_node, budget) when budget <= 0, do: throw(:too_large)

  defp count({:yamerl_doc, root}, budget), do: count(root, budget)

  defp count({:yamerl_seq, _mod, _tag, _pres, entries, _count}, budget),
    do: Enum.reduce(entries, budget - 1, &count/2)

  defp count({:yamerl_map, _mod, _tag, _pres, pairs}, budget),
    do:
      Enum.reduce(pairs, budget - 1, fn {key, value}, left -> count(value, count(key, left)) end)

  defp count(_scalar, budget), do: budget - 1

  # Refuses a mapping key starting with `<<`. A plain `<<` is a merge key:
  # yamerl does not merge, and yaml_elixir's merge would give explicit keys
  # the wrong precedence. yaml_elixir's mapping also drops or renames other
  # keys starting with `<<`, quoted or not, so those are refused too. A `<<`
  # value is data and passes. An anchor between the key marker and the scalar
  # (`&z <<: *b`) keeps the key position.
  defp refuse_merge_keys(fun, after_key?) do
    fn
      message when is_atom(message) ->
        fun.(message)

      token ->
        if after_key?, do: refuse_key(token)
        {:ok, next} = fun.(token)
        {:ok, refuse_merge_keys(next, key_position?(token, after_key?))}
    end
  end

  defp refuse_key({:yamerl_scalar, _line, _column, _tag, _style, :plain, ~c"<<"}),
    do: throw(:merge_key)

  defp refuse_key({:yamerl_scalar, _line, _column, _tag, _style, _sub, ~c"<<" ++ _rest}),
    do: throw(:key_prefix)

  defp refuse_key(_token), do: :ok

  defp key_position?({:yamerl_mapping_key, _line, _column}, _after_key?), do: true
  defp key_position?({:yamerl_anchor, _line, _column, _name}, after_key?), do: after_key?
  defp key_position?(_token, _after_key?), do: false

  # Wraps the constructor's token function. `state.held` is the reversed run
  # of tokens held since a flow collection start (empty when nothing is
  # held), `state.last` the furthest position among tokens already given to
  # `inner`, and `state.prev` the position of the last token given to it.
  defp token_fun(inner, state) do
    fn
      message when is_atom(message) -> inner.(message)
      token -> {:ok, handle(inner, state, token)}
    end
  end

  defp handle(inner, state, {:yamerl_anchor, _line, _column, _name} = anchor) do
    {before, target} =
      state.held |> Enum.reverse() |> Enum.split_while(&(not written_after?(&1, anchor)))

    case target do
      [{:yamerl_collection_start, _, _, _, _, _} | _] ->
        deliver(inner, state, before ++ [anchor | target])

      [{:yamerl_alias, _, _, _} | _] ->
        throw(:anchor_placement)

      [] ->
        if position(anchor) < state.last, do: throw(:anchor_placement)
        deliver(inner, state, before ++ [anchor])
    end
  end

  defp handle(inner, state, {:yamerl_scalar, _, _, _, _, _, _} = scalar),
    do: deliver(inner, state, Enum.reverse([scalar | state.held]))

  defp handle(inner, state, {:yamerl_stream_end, _line, _column} = stream_end) do
    tokens = Enum.reverse([stream_end | state.held])
    if dropped_anchor_aliased?(tokens, state), do: throw(:anchor_placement)
    deliver(inner, state, tokens)
  end

  defp handle(inner, %{held: []} = state, {:yamerl_collection_start, _, _, _, :flow, _} = start),
    do: token_fun(inner, %{state | held: [start]})

  defp handle(inner, %{held: []} = state, token), do: deliver(inner, state, [token])

  defp handle(inner, state, token), do: token_fun(inner, %{state | held: [token | state.held]})

  defp deliver(inner, state, tokens) do
    next = Enum.reduce(tokens, inner, &feed/2)
    positions = Enum.map(tokens, &position/1)

    token_fun(next, %{
      state
      | held: [],
        last: Enum.max([state.last | positions]),
        prev: List.last(positions)
    })
  end

  # yamerl's constructor answers `ok` for tokens that leave it unchanged.
  defp feed(token, inner) do
    case inner.(token) do
      {:ok, next} -> next
      :ok -> inner
    end
  end

  # A held node token written after `anchor`: a collection start or an alias.
  defp written_after?({:yamerl_collection_start, _, _, _, _, _} = token, anchor),
    do: position(token) > position(anchor)

  defp written_after?({:yamerl_alias, _, _, _} = token, anchor),
    do: position(token) > position(anchor)

  defp written_after?(_token, _anchor), do: false

  # yamerl never emits an anchor that no scalar follows. A run reaching the
  # end of the stream may then have lost one; an alias after a flow start in
  # that run may name it, so the run is refused when an `&` appears anywhere
  # from the last delivered token to the end of the text.
  defp dropped_anchor_aliased?(tokens, %{prev: prev, text: text}),
    do: alias_after_flow_start?(tokens, false) and ?& in text_from(text, prev)

  defp alias_after_flow_start?([{:yamerl_collection_start, _, _, _, :flow, _} | rest], _seen),
    do: alias_after_flow_start?(rest, true)

  defp alias_after_flow_start?([{:yamerl_alias, _, _, _} | _rest], true), do: true
  defp alias_after_flow_start?([_token | rest], seen), do: alias_after_flow_start?(rest, seen)
  defp alias_after_flow_start?([], _seen), do: false

  # The characters of `text` from a 1-based yamerl line and column onward.
  defp text_from(text, {line, column}) do
    case text |> String.split("\n") |> Enum.drop(line - 1) do
      [first | rest] ->
        Enum.drop(String.to_charlist(first), column - 1) ++
          ~c"\n" ++ String.to_charlist(Enum.join(rest, "\n"))

      [] ->
        []
    end
  end

  defp position(token), do: {elem(token, 1), elem(token, 2)}
end
