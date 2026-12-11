defmodule Authzura.Native.AuditTest do
  use Authzura.CommittedCase

  alias Authzura.Native.Audit
  alias Authzura.Sources.Native
  alias Ecto.Multi

  setup do
    start_supervised!(
      {Authzura, name: __MODULE__, repo: Repo, source: {Native, []}, poll_interval: nil}
    )

    :ok = Authzura.reload(__MODULE__)
  end

  test "prune deletes only events strictly older than the cutoff" do
    cutoff = ~U[2026-12-01 12:00:00Z]

    Repo.query!(
      """
      INSERT INTO authzura.audit_events(kind, occurred_at)
      VALUES ('old', $1::timestamptz - interval '1 second'),
             ('boundary', $1), ('recent', $1 + interval '1 second')
      """,
      [cutoff]
    )

    assert {:ok, 1} = Audit.prune(__MODULE__, repo: Repo, before: cutoff)

    assert [["boundary"], ["recent"]] =
             Repo.query!("SELECT kind FROM authzura.audit_events ORDER BY kind").rows

    assert {:ok, 0} = Audit.prune(__MODULE__, repo: Repo, before: cutoff)
    assert {:error, :not_ready} = Audit.prune(:missing_instance, repo: Repo, before: cutoff)
  end

  test "record appends independent named steps and rolls back with the host transaction" do
    event = %{
      instance: __MODULE__,
      actor: "owner",
      kind: "grant",
      reason: "onboarding",
      after: %{expires_at: ~U[2027-01-01 00:00:00Z]}
    }

    multi = Multi.new() |> Audit.record(event) |> Audit.record(%{event | kind: "revoke"})
    assert [{{:authzura_audit, first}, _}, {{:authzura_audit, second}, _}] = Multi.to_list(multi)
    refute first == second

    cancel =
      Multi.run(multi, :host, fn repo, _ ->
        assert [[2]] = repo.query!("SELECT count(*) FROM authzura.audit_events").rows
        {:error, :cancel}
      end)

    assert {:error, :host, :cancel, _} = Repo.transaction(cancel)
    assert [] = Repo.query!("SELECT kind FROM authzura.audit_events").rows
    assert {:ok, _} = Repo.transaction(multi)

    assert [
             ["owner", "grant", "onboarding", "2027-01-01T00:00:00Z"],
             ["owner", "revoke", "onboarding", "2027-01-01T00:00:00Z"]
           ] =
             Repo.query!(
               "SELECT actor, kind, reason, after->>'expires_at' FROM authzura.audit_events ORDER BY kind"
             ).rows
  end
end
