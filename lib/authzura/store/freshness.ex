defmodule Authzura.Store.Freshness do
  @moduledoc """
  Shared freshness and retry rules for system policy and tenant roles.
  A successful check confirms the policy as of the start of the check.
  A new observed version restarts the backoff at the initial delay.
  """

  alias Authzura.Options

  @type backoff :: %{initial: non_neg_integer(), max: non_neg_integer(), delay: non_neg_integer()}
  @type retry :: %{version: term(), at: integer(), delay: non_neg_integer()}

  @doc "Reads the instance's monotonic clock in milliseconds."
  @spec now((System.time_unit() -> integer())) :: integer()
  def now(clock), do: clock.(:millisecond)

  @doc "Whether the confirmation remains within the instance's freshness bound."
  @spec fresh?(Options.instance(), integer()) :: boolean()
  def fresh?(%{max_staleness: :infinity}, _confirmed_at), do: true

  def fresh?(%{max_staleness: max, clock: clock}, confirmed_at),
    do: now(clock) - confirmed_at <= max

  @doc "Normalizes a fixed delay or a pair of initial and maximum delays."
  @spec backoff(non_neg_integer() | {non_neg_integer(), non_neg_integer()}) :: backoff()
  def backoff({initial, max}), do: %{initial: initial, max: max, delay: initial}
  def backoff(delay), do: backoff({delay, delay})

  @doc "Advances the startup timer after a failed first load."
  @spec advance(backoff()) :: backoff()
  def advance(%{delay: delay, max: ceiling} = backoff),
    do: %{backoff | delay: (delay * 2) |> max(1) |> min(ceiling)}

  @doc "Whether a failed load of this version must wait before retrying."
  @spec waiting?(retry() | nil, term(), integer()) :: boolean()
  def waiting?(%{version: version, at: at}, version, now), do: now < at
  def waiting?(_, _, _), do: false

  @doc "Schedules a retry, doubling the delay only for the same failed version."
  @spec retry(backoff(), retry() | nil, term(), integer()) :: retry()
  def retry(%{max: ceiling}, %{version: version, delay: delay}, version, now),
    do: retry_at(version, now, min(delay * 2, ceiling))

  def retry(%{initial: initial, max: ceiling}, _, version, now),
    do: retry_at(version, now, min(initial, ceiling))

  defp retry_at(version, now, delay), do: %{version: version, at: now + delay, delay: delay}
end
