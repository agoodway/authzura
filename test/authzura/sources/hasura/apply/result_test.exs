defmodule Authzura.Sources.Hasura.Apply.ResultTest do
  use ExUnit.Case, async: true

  alias Authzura.Sources.Hasura.Apply.Result

  describe "exit_code/1" do
    for status <- [:applied, :unchanged, :dry_run] do
      test "is 0 for #{status}" do
        assert Result.exit_code(%Result{status: unquote(status)}) == 0
      end
    end

    for status <- [:refused, :failed] do
      test "is 1 for #{status}" do
        assert Result.exit_code(%Result{status: unquote(status), error: :denied}) == 1
      end
    end
  end
end
