defmodule Authzura.Sources.Hasura.Normalize.Error do
  @moduledoc """
  A metadata document that cannot be normalized.

  `:kind` is one of:

    * `:unsupported_section` - a section Authzura does not write is present
      and not empty
    * `:invalid` - the document does not parse the way the Hasura engine
      parses it, for example a required key is missing

  `:side` is `:candidate` for the document being applied and `:stored` for
  the stored baseline. `:path` names the offending key, for example
  `["sources", "default", "tables", "public.orders", "event_triggers"]`.

  The message names the path and never contains metadata values.
  """

  @type kind :: :unsupported_section | :invalid
  @type side :: :candidate | :stored

  @type t :: %__MODULE__{
          kind: kind(),
          side: side(),
          path: [String.t()],
          detail: String.t() | nil
        }

  defexception [:kind, :path, :detail, side: :candidate]

  @impl true
  def message(%__MODULE__{kind: kind, side: side, path: path, detail: detail}) do
    base = "#{kind} (#{side}): #{location(path)}"
    if detail, do: "#{base} (#{detail})", else: base
  end

  defp location([]), do: "document"
  defp location(path), do: Enum.join(path, ".")
end
