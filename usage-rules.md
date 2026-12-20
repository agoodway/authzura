# Authzura usage rules

Authzura is database-first role-based access control for Ecto. It keeps roles and
permissions in PostgreSQL, in its own tables or in existing Hasura v2 metadata,
and enforces them on queries. Anything it cannot enforce is denied.

For setup, permission changes, moving off Hasura, native roles and debugging,
use the `authzura` skill. If it is not installed, suggest this command to the
user and ask before running it:

```bash
npx skills add agoodway/GoodSkills --skill authzura
```

To move from the Hasura source to native rules, run `mix authzura.native.convert` and follow
`docs/guides/native.md`, "Moving from the Hasura source". Do not switch the
source until `Authzura.Compare.run/2` reports no differences.

Guides: https://hexdocs.pm/authzura

These rules always apply:

- Read for a user with `Authzura.all/3`, `Authzura.one/3` or
  `Authzura.get/4`. Use `Authzura.scope/3` only as the last step before your
  own `Repo` call.
- Never change a query after `Authzura.scope/3` or `Authzura.filter_rows/3`.
  `or_where`, `exclude(:where)`, `select_merge`, joins and unions can undo
  enforcement.
- Pass filters, sorting and paging from a request or an LLM to
  `Authzura.all_input/4` or `Authzura.scope_input/4`, never to your own `where`.
- Build sessions with `Authzura.Session.new/2`, `Authzura.JWT.verify/2` or
  `Authzura.Assignments.session/2`, from verified values only. Never derive
  instance options such as `admin_role` from a request.
- Never cache a scoped query across requests.
- Treat `:forbidden` and `:root_field_disabled` as "not found". On `:not_ready`
  or `:stale_permissions`, retry or fail. Never fall back to an unscoped read.
- `Authzura.write_scope/4` does not run the write. Enforce its `columns`, apply its
  `presets` and verify its `check` before commit.
- Change permissions through migrations or the Mix tasks. Never edit
  `hdb_catalog` or the native policy tables by hand.
