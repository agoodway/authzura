# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## 0.2.0 (2026-12-20)

Move from the Hasura source to native rules without a manual rewrite.

### Added

- `mix authzura.native.convert` writes one migration that creates the native
  rules of the stored Hasura metadata. It refuses what it cannot convert, with
  the reason and the next step, and prints what it ignores and what it does not
  read. `--accept-warning KIND` accepts a warning of one kind.
- `Authzura.Compare.run/2` compares the Hasura rules with the native rules and
  lists every difference. `Authzura.Compare.line/1` words one
  difference.
- `Authzura.Native.Migration.check_hasura_equivalence/1` runs that comparison
  inside a migration and rolls it back when the sources differ.
- `mix authzura.native.dump` writes the native system policy to readable JSON
  files, and `--check` fails when they are stale.
- `mix authzura.check --native` validates the native policy.
- `mix authzura.gen.native_migration` takes `--function` and
  `--function-permission`.
- A guide, "Moving from the Hasura source", with the order of a safe move.

### Changed

- `Authzura.function_roles/2` returns role names on the native source,
  as it does on the Hasura source.
- Errors from the database name the PostgreSQL condition, such as
  `undefined_table` or `insufficient_privilege`, and never a statement or a
  value. This also changes `last_error` of an instance's status and the
  `error_class` of the load telemetry.
- A native migration is refused when the transaction is not `read committed`.
- `mix authzura.metadata.dump` refuses a directory that holds a `roles.json`,
  the file of a native dump, or is itself a symbolic link.

### Fixed

- One permission with an extremely small number in a filter no longer stops the
  whole native load.

## 0.1.1 (2026-12-17)

### Changed

- An instance whose native tables are missing now fails to load with
  `:native_schema_not_installed`, and the log says which migration to run.

### Fixed

- The release example in the metadata guide passes the `:metadata` setting, so it
  no longer overwrites permissions that migrations manage.
- The test configuration example works with the native source.

## 0.1.0 (2026-12-17)

First release: database-first role-based access control for Ecto and PostgreSQL.

### Added

- **Reads.** `Authzura.all/3`, `one/3`, `get/4` and `scope/3` apply a role's row
  filter, columns, limit, root fields and relationship permissions to Ecto
  queries. Anything that cannot be enforced is denied.
- **Untrusted input.** `all_input/4` and `scope_input/4` take filters, sorting
  and paging from a request and keep them from reading hidden rows.
- **Writes and functions.** `write_scope/4` compiles insert, update and delete
  permissions into Ecto queries. `authorize_function/3` checks execute grants.
- **Integration.** `filter_rows/3` adds only the row filter, for libraries that
  build their own queries.
- **Sessions.** `Authzura.Session.new/2` and `Authzura.JWT.verify/2`.
- **Native source**, the default. PostgreSQL tables for system roles and permissions, tenant
  roles that can only narrow a system role, role assignments with expiry, and an
  audit trail, with `Authzura.Native.Migration`, `Authzura.Roles` and
  `Authzura.Assignments`.
- **Hasura adapter.** `source: {Authzura.Sources.Hasura, []}` reads Hasura v2 metadata from `hdb_catalog`, polls for
  changes and refuses reads when the permissions are stale.
- **Metadata without a Hasura server.** `mix authzura.metadata.apply`, `dump`
  and `convert`, and `Authzura.Migration` to change permissions from Ecto
  migrations with exact rollback. `mix authzura.gen.metadata_migration` writes
  them from the stored values.
- **Checks.** `mix authzura.check` lists every denied or narrowed Hasura
  permission, for CI.
- **Telemetry** for loads, scopes, queries, input and preloads, with bounded
  metadata and no permission values.

### Compatibility

- Elixir 1.19 or later. Tested on PostgreSQL 18.
- The Hasura source is compared with Hasura v2.51.6 by an opt-in parity suite
  and a randomized differential suite. See the
  [Compatibility guide](docs/guides/compatibility.md) for reviewed differences.
- Checked against the metadata of a real application: 240 tables, 982 select
  permissions, 55 functions, 0 denials, 10 warnings.
