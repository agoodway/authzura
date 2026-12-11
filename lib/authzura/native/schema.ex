defmodule Authzura.Native.Schema do
  @moduledoc """
  Installs the native policy schema from a host Ecto migration.
  Pin the target with `up(version: 1)`. The default prefix is `"authzura"`.
  """

  alias Authzura.Native.Schema.Evolver

  @doc "Installs versions through the requested target."
  @spec up(keyword()) :: :ok
  def up(opts) do
    target!(opts, 1, Evolver.current_version())
    prefix!(opts)
    Evolver.up(opts)
  end

  @doc "Returns the installed version in the current migration."
  @spec migrated_version(keyword()) :: non_neg_integer()
  defdelegate migrated_version(opts), to: Evolver

  @doc """
  Rolls back to the target version. Dropping roles, assignments or audit
  history requires an explicit `force: true`.
  """
  @spec down(keyword()) :: :ok
  def down(opts) do
    target!(opts, 0, 0)
    prefix!(opts)
    Evolver.down(opts)
  end

  defp target!(opts, minimum, default) do
    version = Keyword.get(opts, :version, default)

    unless is_integer(version) and version in minimum..Evolver.current_version() do
      raise ArgumentError, "invalid native schema version"
    end

    :ok
  end

  # EctoEvolver substitutes identifiers inside dollar-quoted bodies before splitting SQL.
  @doc false
  @spec prefix!(keyword()) :: String.t()
  def prefix!(opts) do
    prefix = Keyword.get(opts, :prefix, "authzura")

    if not is_binary(prefix) or byte_size(prefix) not in 1..63 or
         String.contains?(prefix, ["$", "--SPLIT--", <<0>>]) do
      raise ArgumentError, "invalid native schema prefix"
    end

    prefix
  end
end
