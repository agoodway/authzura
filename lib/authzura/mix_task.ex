defmodule Authzura.MixTask do
  @moduledoc false
  # Repo resolution and startup shared by the `authzura.*` mix tasks.

  alias Authzura.Store

  @hint "Check the repo's connection settings and that hdb_catalog exists."

  @doc "Resolves a repo module name given on the command line, raising when it is missing."
  @spec repo!(String.t() | nil, String.t()) :: module()
  def repo!(nil, usage), do: Mix.raise("--repo is required. #{usage}")
  def repo!(name, _usage), do: [name] |> Module.concat() |> loaded!()

  @doc "Resolves `--metadata-repo`, defaulting to the data repo."
  @spec metadata_repo(String.t() | nil, module(), String.t()) :: module()
  def metadata_repo(nil, repo, _usage), do: repo
  def metadata_repo(name, _repo, usage), do: repo!(name, usage)

  @doc "Starts the database applications and each distinct repo."
  @spec start([module()]) :: :ok
  def start(repos) do
    {:ok, _apps} = Application.ensure_all_started([:ecto_sql, :postgrex])
    repos |> Enum.uniq() |> Enum.each(&start_repo/1)
  end

  @doc "The bounded, printable kind of a load error."
  @spec kind(term()) :: String.t()
  def kind(reason), do: reason |> Store.error_kind() |> inspect()

  @doc "The hint printed after a load failure."
  @spec hint() :: String.t()
  def hint, do: @hint

  defp loaded!(repo) do
    case Code.ensure_loaded(repo) do
      {:module, ^repo} -> repo
      {:error, _reason} -> Mix.raise("Missing repo #{inspect(repo)}: module is not available")
    end
  end

  defp start_repo(repo) do
    case repo.start_link(pool_size: 2, log: false) do
      {:ok, _pid} -> :ok
      {:error, {:already_started, _pid}} -> :ok
      {:error, reason} -> Mix.raise("could not start #{inspect(repo)}: #{kind(reason)}. #{@hint}")
    end
  end
end
