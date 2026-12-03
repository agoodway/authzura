defmodule Authzura.MixTaskHelpers do
  @moduledoc false
  # Runs a mix task in a test and captures what it printed and how it ended.

  import ExUnit.CaptureIO

  @doc """
  Runs `task.run(args)` and returns the outcome (`:ok` or its exit value),
  what it printed to stdout, and what it printed to stderr.
  """
  @spec run_split(module(), [String.t()]) :: {:ok | term(), String.t(), String.t()}
  def run_split(task, args), do: capture_split(fn -> exit_of(fn -> task.run(args) end) end)

  @doc "Runs `fun` and returns its result, what it printed to stdout and what it printed to stderr."
  @spec capture_split((-> result)) :: {result, String.t(), String.t()} when result: term()
  def capture_split(fun) do
    {{result, output}, errors} = with_io(:stderr, fn -> with_io(fun) end)
    {result, output, errors}
  end

  @doc "`:ok` when `fun` returns, or the reason it exited with."
  @spec exit_of((-> term())) :: :ok | term()
  def exit_of(fun) do
    fun.()
    :ok
  catch
    :exit, reason -> reason
  end
end
