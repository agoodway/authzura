defmodule Authzura.Sources.Hasura.Transition.Error do
  @moduledoc """
  A transition step that cannot be applied.

  `:kind` is one of:

    * `:mismatch` - the stored value at `:address` is not the step's `from`,
      or the object there, or one it sits under, is stored more than once
    * `:has_dependents` - a drop would leave permissions, relationships,
      tables or functions behind
    * `:missing_parent` - the table, function or source the address sits
      under is not in the document
    * `:invalid_step` - the step is malformed (both sides absent, an unknown
      address, a value that carries its own identity or dependents)

  The message names the address and summarises values by their keys only,
  never by their values, which can hold secrets.
  """

  alias Authzura.Sources.Hasura.Transition

  @type kind :: :mismatch | :has_dependents | :missing_parent | :invalid_step

  @type t :: %__MODULE__{kind: kind(), address: term(), detail: String.t() | nil}

  defexception [:kind, :address, :detail]

  @impl true
  def message(%__MODULE__{kind: kind, address: address, detail: nil}),
    do: "#{kind}: #{Transition.label(address)}"

  def message(%__MODULE__{detail: detail} = error),
    do: "#{message(%{error | detail: nil})} (#{detail})"
end
