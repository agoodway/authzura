defmodule Authzura.Sources.Hasura.MigrationFile do
  @moduledoc false
  # Renders transition steps as the body of an Ecto migration module, the
  # `:body` `Igniter.Libs.Ecto.gen_migration/4` writes below
  # `use Ecto.Migration`:
  #
  #     import Authzura.Migration
  #
  #     # an optional comment, one `#` line per line of text
  #     def change do
  #       baseline([...])      # `:baseline`, the converter's file
  #       transition([...])    # `:change`, the generator's file
  #     end
  #
  # Steps print with `inspect/2`: map keys sorted, lists of integers as lists,
  # nothing truncated. The same steps always render the same text, and the
  # text evaluates back to the steps. Igniter formats the file it writes.

  alias Authzura.Sources.Hasura.Transition

  @inspect_opts [
    pretty: true,
    limit: :infinity,
    printable_limit: :infinity,
    charlists: :as_lists,
    custom_options: [sort_maps: true]
  ]

  @doc """
  The migration body for `steps`. `opts[:comment]` is written as comment
  lines above `change/0`.
  """
  @spec body([Transition.step()], :baseline | :change, keyword()) :: String.t()
  def body(steps, kind, opts \\ []) when is_list(steps) and kind in [:baseline, :change] do
    """
    import Authzura.Migration

    #{comment(opts[:comment])}def change do
      #{call(kind)}(#{inspect(steps, @inspect_opts)})
    end
    """
  end

  defp comment(nil), do: ""

  defp comment(text),
    do: text |> String.split(["\r\n", "\n", "\r"]) |> Enum.map_join(&"# #{&1}\n")

  defp call(:baseline), do: "baseline"
  defp call(:change), do: "transition"
end
