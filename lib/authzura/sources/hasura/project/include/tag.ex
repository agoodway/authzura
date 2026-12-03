defmodule Authzura.Sources.Hasura.Project.Include.Tag do
  @moduledoc false

  # A yamerl node module for the local tag `!include`.
  #
  # `key: !include "x.yaml"` constructs the string `"!include x.yaml"`, the
  # same value the quoted-string spelling parses to, so one resolver handles
  # both. Only a scalar can carry the tag; a tagged collection throws
  # `:include_tag_requires_scalar`, which the reader turns into an error.
  # Construction is delegated to yamerl's own string node module, so it
  # works in plain and detailed construction modes.

  # yamerl is an optional dependency.
  @compile {:no_warn_undefined, :yamerl_node_str}

  @tag ~c"!include"

  @doc false
  def tags, do: [@tag]

  @doc false
  def construct_token(constr, node, {:yamerl_scalar, line, column, tag, style, sub, text}) do
    :yamerl_node_str.construct_token(
      constr,
      node,
      {:yamerl_scalar, line, column, tag, style, sub, ~c"!include " ++ text}
    )
  end

  def construct_token(_constr, _node, _token), do: throw(:include_tag_requires_scalar)

  @doc false
  defdelegate node_pres(node), to: :yamerl_node_str
end
