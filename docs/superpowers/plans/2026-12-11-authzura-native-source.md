# Authzura Native Source Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add a native `Authzura.Source` backed by an `authzura` Postgres schema. Tenant-created roles narrow developer-defined base roles, and role assignments are resolved per request. The existing enforcement layer is reused.

**Architecture:**
- The `authzura` schema (EctoEvolver V01) holds roles, permissions, relationships, tracked objects, assignments, audit and per-partition versions.
- `Authzura.Sources.Native` loads system policy into the existing generation.
- Tenant roles load lazily into an ETS role cache owned by the Store. They are overlaid onto the generation once per operation, together with the resolved session (the pinned view).
- Tenant filters and checks compile behind the existing CASE fence, through one shared composition function used by roots, preloads and write scopes.

**Tech Stack:** Elixir, Ecto/Postgrex, PostgreSQL (CI version), EctoEvolver `~> 0.1.0`, Igniter (optional, generator only), StreamData (existing property tests).

**Spec:** `docs/superpowers/specs/2026-12-11-authzura-native-source-design.md`. Read it before any task; §N refers to its sections.

## Global Constraints

- Deny by default; never approximate. Anything unsupported denies with a diagnostic.
- Hasura-source behaviour is unchanged: every existing test passes untouched. A configuration with no `:source` keeps `Authzura.Sources.Hasura`.
- Bounded telemetry: names, counts and classes only. Never session values, literals, filter content, subject ids or tenant role names/ids. On native instances, span metadata `role` is the system role name, or `:tenant_role` for a tenant role or an unresolved claim.
- Policy, assignment and audit queries run with `log: false` and no query telemetry, as `Authzura.Sources.Hasura.Catalog` does.
- Never build a parallel version of existing code (compiler, validator, Store freshness/backoff, migration step model, input and filter limits). Extend at the smallest point. If that is impossible without new logic, stop and report the smallest extension point.
- Elixir style:
  - `with` over nested conditionals;
  - pattern match and guard in function heads (match specific structs);
  - pipes;
  - aliases grouped at module top (`alias Authzura.Model.{A, B}`);
  - no fully qualified calls in function bodies.
- Ecto test migrations are generated, never hand-written: `MIX_ENV=test mix ecto.gen.migration <name> -r Authzura.Test.Repo --migrations-path priv/test_migrations`, one generation per command.
- Git: never `git add`, `commit`, `reset` or `stash`; never touch the index. Each task ends with the change in the working tree and a suggested commit message.
- Every task finishes with `mix format` and `mix quality` clean and `mix test` green. `mix test` excludes the live parity/differential suites (`test/test_helper.exs`); no task requires them.
- No mention of any private application anywhere in the repository.
- Target the latest Postgres used in CI only; no version matrices.

## Shared contracts (every task relies on these)

- **Native role keys.** `Permission.role` and `Session.role` hold the role **id** (uuid string) for native roles. `vars["x-hasura-role"]` holds the name predicates see: the role's name, or for a tenant role its base's name.
- **Session stamp.** `Session.stamp` is `nil`, `{instance, tenant}` (tenant sessions), or `{instance, :system}` (`system_session/2`). A `:table`-mode native instance accepts a session only when `stamp` is `{instance, session.tenant}` or `{instance, :system}`.
- **Permission fields added (Task 3).**
  - `fenced_filter :: AST.t() | nil`: the tenant row filter.
  - `fenced_check :: AST.t() | nil`: the tenant check.
  - `fence_guard :: AST.t() | nil`: the base's select filter, guarding tenant write predicates.

  All three are `nil` for every Hasura and system permission, so their SQL is byte-identical to today's.
- **Stored JSON shapes.**
  - `permissions.filter` and `permissions.check`: `{"v": 1, "where": expr}`.
  - `permissions.presets`: `{"v": 1, "set": {"<column>": operand}}`.
  - `row_limit NULL` means no limit; `root_fields NULL` means `:all`.
  - Session variable names in options and allowlists are normalised to lowercase `x-hasura-*` (`x-authzura-*` accepted and normalised).
- **Source callbacks.** `load_role/3` and `role_versions/2` (Task 7); the spec's `load_role/2` is superseded by `/3`. The Store merges `tenant_session_variables:` from the instance config into the source opts it passes. Limits are not configuration: parsers take them from `Authzura.FilterRules.input_limits/0` (tenant and input filters) and `permission_limits/0` (system filters), produced by Task 2.
- **System-row write guard.** Triggers refuse writes to system rows unless the transaction ran `SET LOCAL authzura.system_write = 'on'`. Only the migration helpers (Task 11) do this.
  - **Scope of the guard:** it protects against accidental writes by application and tenant-API code. It is **not** a privilege boundary for system rows in `roles` and `permissions`, because any role can `SET LOCAL`.
  - **Grants:** they bound the system-only tables (`relationships`, `tracked_*`, `function_permissions`) and `audit_events`.
  - **The docs state both facts**, and that full isolation of system policy from a compromised tenant-writer connection needs the deploy role to be the only role with DML on `roles` and `permissions`, with tenant writes going through a separate service.
- **Validation entry point.** `Authzura.Validator.validate_permissions(permissions :: %{key => Permission.t()}, tables :: %{Table.table_ref() => Table.t()}, adapter :: module()) :: {%{key => Permission.t()}, [Diagnostic.t()]}` (Task 3) validates permissions without re-checking tables. `validate/2` calls it. Task 7 calls it once per cold load, before the ETS insert, and Task 10 calls it on writes.
- **Error terms.** Native parsers reuse the existing terms:
  - `{:unknown_operator, key}` for an unknown operator;
  - `:too_large` for over-size or too many nodes;
  - `:too_deep` for depth;
  - `{:unknown_field, name}` for a column the parse context does not offer.

  `Input` maps `{:unknown_field, name}` to forbidden columns, exactly as it does for Hasura. So on a native instance an unknown column and a hidden column give the same error.
- **Input envelope.** Caller input filters (`all_input`/`scope_input` on a native instance) are the bare expression, with no `{"v": 1, ...}` envelope; stored filters always carry it.

## Review Focus

1. **A tenant filter or check naming a column its base hides**, in any position (filter, check, inside `and`/`or`/`not`): refused at write, denied at load, never compiled. Test: Task 5 `hidden-column probe refused in every position`.
2. **A tenant role used across tenants**: session tenant B with a role of tenant A, or a tenant role claimed by name. Result: `{:error, :forbidden}`, never the role's rows. Tests: Task 7 `tenant mismatch`, Task 8 `claims mode refuses tenant role names`.
3. **A base role edited while its tenant roles are cached**: the next operation sees the narrowed effective permission. Test: Task 7 `system seq change rebuilds tenant role`.
4. **An assignment revoked or expired between two requests**, including expiry with no write: the next `Assignments.session/2` refuses. Test: Task 9 `expiry without writes`.
5. **A session from `Session.new/2` or `JWT.verify/2` passed to a `:table`-mode native instance**: every enforcing entry point refuses. Test: Task 7 `unstamped session refused at every entry point`.

---

### Task 1: Schema V01, installer, packaging, test cleanup

**Files:**
- Modify: `mix.exs`:
  - add `{:ecto_evolver, "~> 0.1.0"}`;
  - add `priv/authzura` to `package.files`.
- Create: `lib/authzura/native/schema.ex` (public, delegating), `lib/authzura/native/schema/evolver.ex` (`use EctoEvolver`), `lib/authzura/native/schema/v01.ex` (`use EctoEvolver.Version`)
- Create: `priv/authzura/sql/versions/v01/v01_up.sql`, `priv/authzura/sql/versions/v01/v01_down.sql`
- Modify: `lib/authzura/migration/error.ex` (add kind `:would_drop_policy`)
- Modify: `test/support/fixture_schema.ex`. `truncate/2` also truncates the `authzura` tables, including `policy_versions`, unless called with `native: false`. `test/support/parity/fixture.ex:145` passes `native: false`, since the parity database has no `authzura` schema.
- Create (generated): `priv/test_migrations/<ts>_install_authzura_native_schema.exs`
- Test: `test/authzura/native/schema_test.exs`

**Interfaces:**
- Produces:
  - `Authzura.Native.Schema.up(keyword()) :: :ok` and `migrated_version(keyword()) :: non_neg_integer()`, both delegating to `Authzura.Native.Schema.Evolver`.
  - `Authzura.Native.Schema.down(keyword()) :: :ok`. It first refuses with `Authzura.Migration.Error` kind `:would_drop_policy` when `roles`, `user_roles` or `audit_events` hold rows, unless `force: true`.
  - Evolver: `use EctoEvolver, otp_app: :authzura, default_prefix: "authzura", versions: [Authzura.Native.Schema.V01], tracking_object: {:table, "roles"}`.
- Tables exactly as spec §1. Triggers:
  - `version_bump()`: statement-level, `SECURITY DEFINER`. Postgres allows transition tables on single-event triggers only, so each table gets three triggers:
    - `AFTER INSERT ... REFERENCING NEW TABLE`
    - `AFTER UPDATE ... REFERENCING OLD TABLE NEW TABLE`
    - `AFTER DELETE ... REFERENCING OLD TABLE`

    They are created on `roles`, `permissions`, `relationships`, `tracked_tables`, `tracked_functions` and `function_permissions`, and share one function that branches on `TG_OP`.
    - It runs `INSERT INTO policy_versions SELECT DISTINCT partition ... ON CONFLICT (partition) DO UPDATE SET version = policy_versions.version + 1` over every affected partition, old and new: `'system'`, or `'role:' || role_id` for tenant roles.
    - A `permissions` row whose role no longer exists (cascade from a role delete) bumps `'role:' || role_id`.
  - **Every trigger function** sets `SET search_path = pg_catalog, pg_temp` and uses `$SCHEMA$`-qualified names.
  - `reserve_role_name()`: row-level, `BEFORE INSERT OR UPDATE OF name`.
    - It first raises unless `current_setting('transaction_isolation') = 'read committed'`. Under a stricter isolation level the check would read an old snapshot. The library's own writers use read committed.
    - It then takes `pg_advisory_xact_lock(hashtextextended('authzura.role_name:' || NEW.name, 0))`.
    - Finally it refuses a tenant role with a system role's name, and a system role with any tenant role's name.
  - `roles_immutable()`: refuses changes to `tenant_id` and `is_system`.
  - `user_roles_tenant()`: refuses a tenant role of another tenant.
  - `system_write_guard()`: on `roles` and `permissions` for system rows only, and on `relationships`, `tracked_tables`, `tracked_functions` and `function_permissions`. It refuses unless `current_setting('authzura.system_write', true) = 'on'`. A `permissions` row whose role is already gone (cascade) is allowed.

- [x] **Step 1: Generate the test migration** (name `install_authzura_native_schema`). Body: `alias Authzura.Native.Schema`; `def up, do: Schema.up(version: 1)`; `def down, do: Schema.down(version: 0, force: true)`.

- [x] **Step 2: Write failing tests** (`use Authzura.CommittedCase`), one per rule, each asserting the Postgres error code:
  - `system role has no tenant and no base` (`check_violation`);
  - `base must be a system role` (`foreign_key_violation`);
  - `base delete restricted`;
  - `tenant_id and is_system immutable` (`raise_exception`);
  - `tenant role may not take a system name`, `system role may not take a tenant name`;
  - `cross-tenant assignment refused`; a system role in any tenant succeeds;
  - `version rows upserted per partition`:
    - a tenant role R gets `role:<R>` at 1;
    - a permission on R bumps it to 2;
    - a system permission bumps `system` only;
  - `system rows need the write guard`: inserting a system role without `SET LOCAL authzura.system_write = 'on'` raises, with it succeeds; tenant rows never need it;
  - `relationships columns paired` (`check_violation`);
  - `filter format enforced shallowly` (`filter IS NULL OR filter ? 'v'`);
  - `down refuses with policy data unless forced`;
  - `truncate cleans native tables` (`FixtureSchema.truncate/2` empties `roles` and `policy_versions`);
  - `cascade delete needs no guard`: deleting a tenant role with permissions succeeds without `SET LOCAL`, and bumps `role:<id>`;
  - `rename is checked`: renaming a tenant role to a system role's name raises;
  - `name check refuses repeatable read`: a role insert inside a `REPEATABLE READ` transaction raises;
  - `trigger functions pin search_path`: every function in the schema has `search_path=pg_catalog, pg_temp` in `pg_proc.proconfig`.

- [x] **Step 3: Run:** `mix test test/authzura/native/schema_test.exs` — Expected: FAIL.

- [x] **Step 4: Implement** the schema (`$SCHEMA$`, `--SPLIT--`), installer and cleanup change.

- [x] **Step 5: Run** the Step 3 command — Expected: PASS.

- [x] **Step 6: Add `concurrent same-name inserts serialise`.** Two tasks on separate connections insert a system role `support` (with the guard on) and a tenant role `support` in open transactions; exactly one commits. Run — Expected: PASS.

- [x] **Step 7: Run** `mix hex.build --unpack` and check `priv/authzura/sql/versions/v01/v01_up.sql` is in the package. Delete the unpacked directory afterwards.

- [x] **Step 8: Stop for review.** Suggested message: `feat: Add the authzura native schema`.

---

### Task 2: Shared filter rules and the native filter parser

**Files:**
- Create: `lib/authzura/filter_rules.ex`
- Modify: `lib/authzura/sources/hasura/bool_exp.ex` and `lib/authzura/input.ex` (call the extracted rules; move, do not copy: the depth/node limits, literal range checks, backreference and pattern-size checks from `BoolExp`, and the list and pattern-count limits at `input.ex:92-103,450-474`)
- Create: `lib/authzura/sources/native/filter.ex`
- Test: `test/authzura/filter_rules_test.exs`, `test/authzura/sources/native/filter_test.exs`. Existing BoolExp and Input tests stay green.

**Interfaces:**
- Produces: `Authzura.FilterRules`, holding the moved functions with their existing signatures, plus `input_limits/0` and `permission_limits/0`. These return the maps now held as private attributes at `input.ex:92` and `sources/hasura/metadata.ex:84,111`, and both old call sites use them. No behaviour change.
- Produces: `Authzura.Sources.Native.Filter.parse(json :: map(), mode :: :system | :tenant | :input, ctx :: map()) :: {:ok, Authzura.AST.t()} | {:error, [{[String.t()], term()}]}`.
  - `ctx` keys: `:table`, `:tables`, `:adapter`. Limits come from `FilterRules`: `permission_limits/0` for `:system`, `input_limits/0` for `:tenant` and `:input`.
  - In `:tenant` mode, `ctx` also has `:allowed_columns` (`MapSet` of the base's select columns) and `:session_variables` (`MapSet` of normalised names).
  - `:system` and `:tenant` take the `{"v": 1, "where": ...}` envelope; `:input` takes a bare expression.
  - Error terms follow the Shared contracts.
  - `:tenant` applies every input-only check as well: list caps, pattern length and trailing escape.
- Produces: `Authzura.Sources.Native.Filter.parse_presets(json :: map(), ctx :: map()) :: {:ok, %{String.t() => AST.value()}} | {:error, [{[String.t()], term()}]}`.

- [x] **Step 1: Write failing tests:**
  - **Operators:** every row of the operator table in §2. For example, `%{"v" => 1, "where" => %{"status" => %{"not.in" => ["a"]}}}` gives `{:compare, "status", :nin, {:literal, ["a"]}}`. `"is" => nil` gives `is_null` true; `"is" => "not.null"` gives false; `match` → `:regex`; `cs` → `:contains`.
  - **Native-only keys:** `similar`, `not.similar`, `has_key`, `has_keys_any`, `has_keys_all`.
  - **Unknown operators:** `"ov"`, `"fts"`, `"isdistinct"` → `{[col, op], {:unknown_operator, op}}`.
  - **Operands:**
    - `%{"session" => "user-id"}` → `{:session, "x-hasura-user-id"}`;
    - `%{"literal" => %{"a" => 1}}` → `{:literal, %{"a" => 1}}`;
    - a bare object operand → `:invalid_operand`.
  - **Patterns and versions:** `like` keeps `*` literally. A missing or unknown `"v"` → `{[], :unsupported_format_version}`.
  - **`:tenant` refusals:**
    - a column outside `:allowed_columns` → `{:unknown_field, name}`, the same term as a nonexistent column, whatever the operator;
    - relationship keys and `exists` → `:not_allowed_in_tenant_filter`;
    - `match`/`imatch`/`similar` and their negations → `:pattern_not_allowed`;
    - a session name outside the allowlist → `:session_variable_not_allowed`;
    - 9 levels → `:too_deep`; 101 nodes → `:too_large`;
    - an over-long `in` list, an over-long pattern and a trailing escape give the input path's existing terms.
  - **`:input` on a native instance:** an unknown column and a hidden column produce the same error through `Authzura.all_input/4`. This test belongs to Task 4, once the source exists.
  - **`:system`** accepts relationships and `{"exists": {"table": ["public","orgs"], "where": ...}}`.
  - **`:input`** matches today's input rules.
  - **`parse_presets/2`:** parses literal and session operands, and refuses an unknown column.
  - **`filter_rules_test.exs`:** each moved check, with the existing error terms; `input_limits/0` and `permission_limits/0` equal the values the two old call sites used.

- [x] **Step 2: Run:** `mix test test/authzura/sources/native/filter_test.exs test/authzura/filter_rules_test.exs` — Expected: FAIL.

- [x] **Step 3: Extract `Authzura.FilterRules`.** Run `mix test test/authzura/sources/hasura test/authzura/input_test.exs test/property` — Expected: PASS, unchanged. If `test/authzura/input_test.exs` does not exist, use `test/authzura` instead.

- [x] **Step 4: Implement** the parser. Column typing goes through the adapter's `operator_signature/1` and `cast_value/4`, as `BoolExp` does.

- [x] **Step 5: Run** the Step 2 command — Expected: PASS.

- [x] **Step 6: Stop for review.** Suggested message: `feat: Parse the native filter format`.

---

### Task 3: Fenced permission fields, shared composition, operation index, Validator for writes

**Files:**
- Modify: `lib/authzura/model/permission.ex` (add `fenced_filter`, `fenced_check`, `fence_guard`, all default `nil`)
- Create: `lib/authzura/predicate.ex`
- Modify: `lib/authzura/scope.ex`:
  - `fence/2` moves to `Authzura.Predicate`;
  - roots call `compose/4`.
- Modify: `lib/authzura/preload/tree.ex` (`condition/3` calls `compose/4`)
- Modify: `lib/authzura/write_scope.ex`:
  - targets and checks through `compose/4`;
  - permission lookup through `Generation.permission/4`.
- Modify: `lib/authzura/store.ex` (publish builds `write_permissions`), `lib/authzura/store/generation.ex` (field `write_permissions`, `permission/4`)
- Modify: `lib/authzura/compiler.ex` (add `validate_preset/3`), `lib/authzura/validator.ex`
- Test: `test/authzura/predicate_test.exs`, `test/authzura/write_scope_fence_test.exs`, `test/authzura/preload/tree_fence_test.exs`, `test/authzura/validator_test.exs`, `test/authzura/store/generation_test.exs`

**Interfaces:**
- Produces: `Authzura.Predicate.compose(Permission.t(), kind :: :filter | :check | :write_filter, compiled_base :: Ecto.Query.dynamic_expr() | nil, ctx :: Compiler.ctx()) :: {:ok, Ecto.Query.dynamic_expr() | nil} | {:error, Compiler.public_reason()}`.
  - With no fenced field for `kind`, it returns `compiled_base` unchanged, so existing SQL is byte-identical.
  - `:filter` (reads) → `base AND (CASE WHEN base THEN fenced_filter ELSE false END)`.
  - `:write_filter` (update/delete targets) → `base AND guard AND (CASE WHEN base AND guard THEN fenced_filter ELSE false END)`, where `guard` is `fence_guard`.
  - `:check` → `base AND guard AND (CASE WHEN base AND guard THEN fenced_check ELSE false END)`. A resulting row invisible to the base select filter fails the check, so the write rolls back.
  - A fenced field that is set without `fence_guard` for a write kind is `{:error, :forbidden}`.
  - When a fenced field is set, a `nil` `compiled_base` means `true`: the result is never `nil`, so a tenant check survives when the base update has no check.
  - Fenced ASTs are compiled with `Compiler.compile_public/2` under the same ctx.
- Modify: `Scope.enum_comparisons?` (`lib/authzura/scope.ex:530-556`) and its preload counterpart also inspect `fenced_filter`, so a stale enum label there gives `:stale_permissions` rather than raising.
- Produces: `Authzura.Predicate.fence(Ecto.Query.dynamic_expr(), Ecto.Query.dynamic_expr()) :: Ecto.Query.dynamic_expr()`.
- Produces: `Generation` field `write_permissions :: %{{String.t(), Table.table_ref(), :insert | :update | :delete} => Permission.t()}`, holding non-denied permissions only, built at publish. Select templates keep their `{role, ref}` keys.
- Produces: `Generation.permission(Generation.t(), role :: String.t(), Table.table_ref(), Permission.operation()) :: {:ok, Permission.t()} | {:error, :forbidden}`. `:select` reads `templates`; writes read `write_permissions`; `backend_only` permissions are `:forbidden`.
- Produces: `Compiler.validate_preset(AST.value(), Column.t(), ctx :: Compiler.ctx()) :: :ok | {:error, term()}`. It works with `session: :validate`.
- Produces: `Validator.validate_permissions/3` (signature in Shared contracts). `validate/2` delegates its permission checks to it.
  - It checks every permission's select `filter` (as today), the update/delete `filter`, `check`, `presets`, `fenced_filter`, `fenced_check` and `fence_guard`, for every source.
  - A failure denies that permission. Diagnostics on **write** operations keep `:warning` severity, as Hasura write problems are today (`sources/hasura/metadata.ex:656-657`), so `mix authzura.check` exit codes for Hasura projects do not change.
  - Fenced fields on select permissions are `:deny` severity; only native tenant roles have them.

- [x] **Step 1: Write failing tests:**
  - **`predicate_test.exs`:**
    - for each `kind` with no fenced field, the SQL (`Ecto.Adapters.SQL.to_sql/3`) equals the SQL without `compose`;
    - with a fenced field, `CASE WHEN` appears once;
    - a write kind without `fence_guard` → `{:error, :forbidden}`;
    - `:check` with a `nil` base and a `fenced_check` returns a non-nil dynamic containing the fenced check.
  - **`write_scope_fence_test.exs`** (`use Authzura.CommittedCase`, snapshot via `Authzura.TestSource`):
    - an update permission with `fenced_filter` and `fence_guard` carries both in the target SQL;
    - `fenced_check` is fenced in the check SQL;
    - a write permission present only in `write_permissions` of a hand-built `%Generation{write_permissions: ...}` is honoured;
    - `tenant update check with no base check is enforced`: a row failing the fenced check rolls the write back.
  - **`tree_fence_test.exs`:** a preload level whose target permission has a `fenced_filter` returns only rows the fenced filter admits (rows via `Authzura.all/3`).
  - **`validator_test.exs`:**
    - an insert `check` naming an unknown column is denied;
    - an unknown preset column is denied;
    - a `fenced_filter` type mismatch is denied;
    - a Hasura write-permission problem stays a `:warning` (existing `mix authzura.check` tests unchanged);
    - `validate_permissions/3` on a bare map of permissions returns the same verdicts as `validate/2`.
  - **`generation_test.exs`:** `permission/4` for select and update; `backend_only` → `:forbidden`.

- [x] **Step 2: Run:** `mix test test/authzura/predicate_test.exs test/authzura/write_scope_fence_test.exs test/authzura/preload/tree_fence_test.exs test/authzura/validator_test.exs test/authzura/store/generation_test.exs` — Expected: new tests FAIL.

- [x] **Step 3: Implement.**

- [x] **Step 4: Run** the Step 2 command, then `mix test` — Expected: all PASS, including `test/authzura/store_test.exs` (template keys unchanged).

- [x] **Step 5: Stop for review.** Suggested message: `feat: Compose fenced permission predicates in one place`.

---

### Task 4: Native source (system partition), options, admin role, fixtures

**Files:**
- Create: `lib/authzura/sources/native.ex`, `lib/authzura/sources/native/loader.ex`, `lib/authzura/sources/native/version.ex`
- Modify: `lib/authzura/model/snapshot.ex` (add `roles: %{}`), `lib/authzura/options.ex`
- Modify: `lib/authzura/store/generation.ex`. `admin_role?/2` gains a generation clause, and both call sites, `access/3` (`generation.ex:112`) and `function_allowed?/3` (`generation.ex:86`), call it with the generation.
- Modify: `lib/authzura/store.ex`:
  - it merges `tenant_session_variables:` into source opts;
  - a public `source_config(instance) :: {:ok, %{source: module(), opts: keyword(), assignments: atom()}} | {:error, :not_ready}`, read from the published generation, for Tasks 9 and 10.
- Create: `test/support/native_fixture.ex`
- Test: `test/authzura/sources/native_test.exs` (`use Authzura.CommittedCase`), `test/authzura/options_test.exs`, `test/authzura/store/generation_test.exs`

**Interfaces:**
- Consumes: Task 1 schema, Task 2 `Filter.parse/3` and `parse_presets/2`.
- Produces: `Authzura.Sources.Native` with `load/1`, `version/2` and `parse_input/2`.
  - Options: `:repo` (the repo holding `authzura`), `:prefix` (default `"authzura"`), `:max_retries` (default as the Hasura source).
  - Coherence follows the Hasura source (`lib/authzura/sources/hasura.ex:226-260`): one `REPEATABLE READ, READ ONLY` transaction when the source and data repo are the same; separate reads, a version re-check and retries up to `:max_retries` (then `{:error, :unstable_source}`) when they differ. Extract the shared retry/compare helper from the Hasura source rather than copying it.
  - `load/1` builds the `Snapshot`:
    - `tables`: tracked tables, introspected, with relationships;
    - `permissions`: system roles' permissions keyed `{role_id, ref, op}`, with `Permission.role = role_id`;
    - `functions`: tracked functions mapped to the `MapSet` of system role ids;
    - `roles`: `%{role_id => %{name: String.t(), system?: true}}`;
    - `version`: `{{counter, digest}, fingerprint}`, where `digest` is `md5` over the system partition's rows in key order, computed in SQL.
  - `parse_input/2` parses with `Filter.parse(_, :input, _)`.
- Produces: `Authzura.Sources.Native.load_current_transaction(opts :: keyword()) :: {:ok, Snapshot.t()} | {:error, term()}`, which loads inside the caller's open transaction (as `lib/authzura/sources/hasura.ex:389-403` does), for Task 11.
- Produces: `Generation.admin_role?(Generation.t(), String.t() | nil) :: boolean()`, keeping the existing config-map clause. With a non-empty `snapshot.roles`, it is true only when the role id's name equals `admin_role`.
- Produces options:
  - `assignments: :table | :claims` (default `:claims` for Hasura, `:table` for native);
  - `tenant_session_variables: [String.t()]` (default `[]`, normalised);
  - `max_tenant_roles: pos_integer()` (default `10_000`);
  - `max_role_loads: pos_integer()` (default `8`);
  - `role_load_timeout: pos_integer()` (default `5_000`).
  
  With `Authzura.Sources.Native`, `max_staleness: :infinity` is rejected unless test hooks are on.
  - The check takes the flag as an argument, as `call_schema/1` does (`options.ex:268-270`): `Options.instance!(opts, test_hooks?)`, where the public `instance!/1` passes the compile-time `@test_hooks`.
  - The test calls `instance!/2` with `false`.
- Produces (test support): `Authzura.NativeFixture`:
  - `system_role(repo, name, permissions)` and `tenant_role(repo, tenant, name, base_id, permissions)`, returning ids. Both set `authzura.system_write` where needed.
  - `assign(repo, tenant, subject, role_id)`.
  - `stamped_session/5` is added in Task 6, which creates the session fields it needs.

- [x] **Step 1: Write failing tests:**
  - **`load/1`:**
    - maps a system role's select permission (parsed AST, columns, limit, root fields);
    - relationships land on their `Table`;
    - a tracked function with no grant maps to an empty `MapSet`;
    - an unknown operator gives a denied permission with a diagnostic.
  - **`version/2`:**
    - changes when a permission row changes;
    - changes after a simulated restore (edit rows, then `UPDATE policy_versions SET version = 1`);
    - is stable with no change.
  - **`load_current_transaction/1`** sees rows written earlier in the same transaction.
  - **`options_test.exs`:** the defaults above; `instance!(opts, false)` rejects `:infinity` for native.
  - **`generation_test.exs`:** native `admin_role?/2` matches the configured name only through the id; the existing config-map tests stay green.
  - **End to end** (a native instance with `assignments: :claims`, sessions from `Session.new/2` whose role is the system role's **id**; name resolution arrives in Task 8):
    - the configured `admin_role` reads every row through `Authzura.all/3`;
    - `Authzura.all_input/4` gives the same error for a nonexistent column and for a column the role cannot select.

- [x] **Step 2: Run:** `mix test test/authzura/sources/native_test.exs test/authzura/options_test.exs test/authzura/store/generation_test.exs` — Expected: new tests FAIL.

- [x] **Step 3: Implement.**

- [x] **Step 4: Run** the Step 2 command, then `mix test` — Expected: PASS.

- [x] **Step 5: Stop for review.** Suggested message: `feat: Load system policy from the native schema`.

---

### Task 5: Tenant role derivation

**Files:**
- Create: `lib/authzura/model/role_overlay.ex`, `lib/authzura/sources/native/derive.ex`
- Modify: `test/support/gen.ex` (generators for native base/tenant pairs and rows)
- Test: `test/authzura/sources/native/derive_test.exs`, `test/property/native_derive_property_test.exs` (`use Authzura.CommittedCase` for the property's reads)

**Interfaces:**
- Produces: `%Authzura.Model.RoleOverlay{role_id: String.t(), tenant: String.t(), base_id: String.t(), base_name: String.t(), version: term(), system_seq: pos_integer() | nil, permissions: %{{String.t(), Table.table_ref(), Permission.operation()} => Permission.t()}, diagnostics: [Diagnostic.t()]}`.
- Produces: `Authzura.Sources.Native.Derive.effective(raw :: map(), Snapshot.t(), ctx :: map()) :: RoleOverlay.t()`.
  - `raw` is `%{id, tenant_id, base_role_id, version, permissions: [%{table, operation, columns, filter, check, row_limit, allow_aggregations, root_fields}]}`.
  - `ctx` holds `:adapter` and `:session_variables`.
  - `system_seq` is left `nil`; the RoleCache sets it at insert (Task 7).
  - A base permission counts only with `status: :ok`. A denied base permission is treated as absent, so a tenant permission on it is denied `:not_in_base`, and a tenant write without an `:ok` base select is denied `:write_requires_base_select`.
  - Each effective permission keeps the **base's** `filter`, `check` and `presets` as its own fields.
  - The tenant filter goes in `fenced_filter`; the tenant check in `fenced_check`. Both are parsed with `Filter.parse(_, :tenant, _)` against the base's select columns.
  - For write operations, `fence_guard` is the base's select filter. A tenant write permission on a table where the base has no select permission is denied with `:write_requires_base_select`.
  - Every other field follows the §4 table.
- Produces: `Derive.strip_to_tenant_rules(stored_permissions :: [map()], Snapshot.t(), ctx) :: {[map()], [Diagnostic.t()]}`, used by `copy_from_base` in Task 10. It removes relationships, `exists` and regex operators from copied base filters and reports each removal.

- [x] **Step 1: Write failing tests** (pure), one per §4 row:
  - columns: `["id","title","salary"]` on base `["id","title"]` → `["id","title"]`;
  - limit: `min(10, 50)`, with `nil` meaning no limit;
  - an operation the base lacks → denied `:not_in_base`;
  - write without base select → denied;
  - `fence_guard` equals the base select filter;
  - presets and `backend_only` equal the base's;
  - `hidden-column probe refused in every position`: filter, check, nested `and`/`or`/`not`;
  - `base narrowed later` → narrower effective columns;
  - `denied base select gives denied tenant` and `denied base select gives :write_requires_base_select`;
  - `strip_to_tenant_rules/3` drops an `exists` and reports it.

- [x] **Step 2: Write the property test.** For generated base and tenant permissions, fixture rows and sessions, read through the base role and through the tenant role with no limit. Assert:
  - the tenant's rows **equal** the base's rows that satisfy the tenant predicate, computed with `test/support/permission_oracle.ex` (so an always-empty result fails);
  - its columns ⊆ the base's;
  - 200 cases.

- [x] **Step 3: Run:** `mix test test/authzura/sources/native/derive_test.exs` — Expected: FAIL. The property's reads need Task 7's cache. Write it now with `@tag :skip` and the comment `enabled in Task 7`; Task 7 Step 4 removes the tag.

- [x] **Step 4: Implement** `effective/3` and `strip_to_tenant_rules/3`.

- [x] **Step 5: Run** the Step 3 command — Expected: PASS (the property is skipped).

- [x] **Step 6: Stop for review.** Suggested message: `feat: Derive tenant role permissions from their base`.

---

### Task 6: Sessions and JWT identity mode

**Files:**
- Modify: `lib/authzura/session.ex`, `lib/authzura/jwt.ex`
- Test: `test/authzura/session_test.exs`, `test/authzura/jwt_test.exs`

**Interfaces:**
- Produces: `%Authzura.Session{role, vars, tenant: nil, stamp: nil}`, per the shared contracts.
- Produces: `Session.new/2` options `tenant:` and `aliases: :native`.
  - With `:native`, `x-authzura-*` keys normalise to `x-hasura-*`; a conflict is `{:error, {:invalid_session, :conflicting_variable, name}}`.
  - Without it, behaviour is exactly today's.
- Produces: `Session.with_role(Session.t(), role_key :: String.t(), role_var :: String.t()) :: Session.t()`.
- Produces: `JWT.verify(token, opts)` with `mode: :identity`, returning `{:ok, claims :: map()}`. Signature, `alg` and `exp` rules are unchanged; no role claims are required. The default mode is unchanged.
- Produces (test support, in `test/support/native_fixture.ex`): `NativeFixture.stamped_session(instance, tenant | :system, role_id, role_var, vars) :: Session.t()`. It builds a stamped `%Session{}` directly, for Tasks 7 and 8, which run before `Assignments` exists.

- [x] **Step 1: Write failing tests:**
  - aliasing and conflicts;
  - without `aliases:`, `x-authzura-user-id` is dropped as today;
  - `tenant:` lands on the struct;
  - `with_role/3` sets `role` and `vars["x-hasura-role"]` independently;
  - `mode: :identity` accepts a token without role claims and rejects `alg: none` and a bad signature exactly as the default mode does.

- [x] **Step 2: Run:** `mix test test/authzura/session_test.exs test/authzura/jwt_test.exs` — Expected: new FAIL.

- [x] **Step 3: Implement.**

- [x] **Step 4: Run** the Step 2 command and `mix test` — Expected: PASS.

- [x] **Step 5: Stop for review.** Suggested message: `feat: Add tenant, stamp and native aliases to sessions`.

---

### Task 7: Role cache, pinned view, stamp enforcement

**Files:**
- Create: `lib/authzura/store/role_cache.ex` (ETS operations, single-flight, eviction), `lib/authzura/store/freshness.ex` (the Store's freshness and backoff functions, extracted and parameterised; the Store keeps calling them)
- Modify: `lib/authzura/store.ex`:
  - `init/1` creates the instance's public ETS table (`read_concurrency: true`) and starts a linked `Task.Supervisor`; the Store stays the instance's child process;
  - the poll also reads cached roles' versions;
  - `reload/1` drops all cached roles.
- Modify: `lib/authzura/source.ex` (optional callbacks), `lib/authzura/sources/native.ex` (`load_role/3`, `role_versions/2`), `lib/authzura/store/generation.ex` (`overlay/2`)
- Modify: `lib/authzura.ex`:
  - `current/1` stays for sessionless functions (`function_roles/2`, `status`, `diagnostics/1`);
  - add `view/2`;
  - build closures take `(generation, session, opts)`.
- Modify: `lib/authzura/telemetry.ex` and `lib/authzura.ex` (`execute_with` and the other spans):
  - span metadata `role` is resolved **after** the view;
  - Hasura: unchanged;
  - native system role: its name from `snapshot.roles`;
  - tenant role or anything unresolved: `:tenant_role`.
- Modify: `lib/authzura/sources/native.ex`. Test-only `:before_load_role` and `:before_role_versions` options are zero-arity functions called before each query, mirroring `before_verify` (`lib/authzura/sources/hasura.ex:208`). They gate loads in tests.
- Modify: `lib/authzura/options.ex`. A `:after_view` test hook (`fn -> any end`, in `@hook_schema`, `options.ex:147-154`) is called right after the view resolves. It is used by `cache swap mid-operation`.
- Test: `test/authzura/store/role_cache_test.exs`, `test/authzura/native_entry_points_test.exs`

**Interfaces:**
- Consumes: Task 4 source and fixtures, Task 5 `Derive.effective/3`, Task 6 `Session`.
- Produces (optional `Authzura.Source` callbacks):
  - `load_role(opts :: keyword(), role_id :: String.t(), Snapshot.t()) :: {:ok, RoleOverlay.t()} | {:error, :not_found} | {:error, term()}`. The native implementation reads the role, its permissions and its `policy_versions` counter and digest in one `REPEATABLE READ` transaction, then calls `Derive.effective/3`.
  - `role_versions(opts :: keyword(), [String.t()]) :: {:ok, %{String.t() => {integer(), binary()}}} | {:error, term()}`. It is one query, with a digest per role over that role's rows; missing ids are absent from the map.
- Produces: `Generation.overlay(Generation.t(), RoleOverlay.t()) :: {:ok, Generation.t()} | {:error, :forbidden}`.
  - It is a pure merge, run on every operation: no validation and no compilation.
  - The overlay's permissions go into `templates` (select, as `{Permission.indexed(p), p.filter}`) and `write_permissions` (writes).
  - `overlay.system_seq != generation.seq` gives `{:error, :forbidden}`.
- **Cold load sequence:**
  1. `load_role/3`;
  2. `Validator.validate_permissions(overlay.permissions, generation.snapshot.tables, adapter)`, once;
  3. set `system_seq: generation.seq`;
  4. publication check (below);
  5. ETS insert.
- Produces: `Authzura.Store.RoleCache.view(instance :: atom(), Generation.t(), Session.t()) :: {:ok, Generation.t(), Session.t()} | {:error, :forbidden | :not_ready | :stale_permissions}`.
  - **Hasura instance or system role:** returns the inputs, after the stamp check in `:table` mode.
  - **Tenant role:** returns the overlaid generation, and the session via `Session.with_role(session, role_id, base_name)`.
  - **Claims mode:** resolved as Task 8 specifies.
  - **Cache rules:**
    - single-flight per role id;
    - at most `max_role_loads` concurrent loads across roles, the rest waiting;
    - `role_load_timeout`, then `:not_ready` for that call, with per-role backoff from `Freshness`;
    - absent roles cached until the next poll;
    - LRU with `max_tenant_roles`, plus idle eviction after 10 poll intervals.
  - **Publication:** after a load, re-read the role's version with `role_versions/2`. Insert only if it equals the loaded version and the instance incarnation and `generation.seq` are unchanged. Otherwise discard; waiters retry once, then get `:not_ready`.
  - **Freshness:** stamps use the time the load or poll **started**. An entry is stale when its own stamp or the generation's is older than `max_staleness`.
- Produces: `Authzura.diagnostics(instance, role: role_id) :: {:ok, [Diagnostic.t()]} | {:error, :not_ready}`. `diagnostics/1` is unchanged.
- Produces telemetry `[:authzura, :role_cache, :load | :evict]` with `instance` and `result` only.
- Produces: `view(opts, session)` in `lib/authzura.ex`, used by `scope`, `all`, `one`, `get`, `all_input`, `scope_input`, `filter_rows`, `write_scope`, `permission`, `allowed_columns`, `validate_columns` and `authorize_function`. Each resolves the view once and passes the **resolved** generation and session to its builder. `function_allowed?/3` returns `false` where the others return `{:error, :forbidden}`.

- [x] **Step 1: Write failing tests** (`use Authzura.CommittedCase`, a native instance, sessions from `NativeFixture.stamped_session/5`):
  - `cold load then hit`: count `load` telemetry;
  - `single-flight`: 10 concurrent reads, one load;
  - `bounded concurrent loads`: `max_role_loads: 2`, 5 roles gated; at most 2 `load_role` calls are in flight;
  - `load timeout fails closed` → `{:error, :not_ready}`;
  - `tenant mismatch` → `{:error, :forbidden}`;
  - `system seq change rebuilds tenant role`: narrow the base via SQL with the guard on, `Authzura.reload/1`, and the next read returns the narrowed columns;
  - `role edit dropped on poll`;
  - `tenant digest restore`: edit the role's rows, reset its counter; the poll still drops the entry;
  - `revocation during cold load`: delete a permission while `load_role` is gated, then release; the result is discarded and the next read sees the deletion;
  - `lost poll recovery`: the poll fails twice, then succeeds; entries are renewed and not served past `max_staleness` meanwhile;
  - `restart during load`: kill the Store while a load is gated; the next read after restart loads afresh;
  - `eviction at cap`: `max_tenant_roles: 2`, three roles;
  - `per-entry staleness` → `:stale_permissions`;
  - `cache swap mid-operation`: pause after the view resolves via a test hook, edit and reload, resume; the SQL uses the pinned permission;
  - `role-name recreation`: delete a tenant role and create one with the same name; an old cached id never serves the new role;
  - `per-role diagnostics`;
  - `telemetry role metadata`:
    - a native system role's span carries its name;
    - a tenant role's span carries `:tenant_role`;
    - a rejected claim carries `:tenant_role`;
    - no span carries a uuid.
- `native_entry_points_test.exs`: `unstamped session refused at every entry point`, looping over the list above, plus `function_allowed?/3 == false`.

- [x] **Step 2: Run:** `mix test test/authzura/store/role_cache_test.exs test/authzura/native_entry_points_test.exs` — Expected: FAIL.

- [x] **Step 3: Implement.** Extract `Freshness` first and re-run `mix test test/authzura/store_test.exs` — Expected: PASS, unchanged. Then build the cache.

- [x] **Step 4: Enable** Task 5's property test (remove `@tag :skip`). Run the Step 2 command, `mix test test/property/native_derive_property_test.exs` and `mix test` — Expected: PASS.

- [x] **Step 5: Stop for review.** Suggested message: `feat: Cache tenant roles and pin one policy view per operation`.

---

### Task 8: Claims mode on native instances

**Files:**
- Modify: `lib/authzura/store/role_cache.ex`
- Test: `test/authzura/native_claims_test.exs`

**Interfaces:**
- Consumes: Task 7 `view/3`.
- Behaviour, `assignments: :claims` on a native instance:
  - `session.role` must be a system role **name** (mapped to its id through `snapshot.roles`) or a tenant role **id** of `session.tenant`. Anything else is `{:error, :forbidden}`.
  - The returned session has the id as `role`, and the name (a tenant role's base name) as the role variable.

- [x] **Step 1: Write failing tests:**
  - `claims mode refuses tenant role names`;
  - a tenant role id of another tenant → `:forbidden`;
  - a system role by name reads rows;
  - `role variable is the base name`: a base filter on `{"session": "role"}` behaves identically for the base and its tenant role.

- [x] **Step 2: Run:** `mix test test/authzura/native_claims_test.exs` — Expected: FAIL.

- [x] **Step 3: Implement.**

- [x] **Step 4: Run** the Step 2 command and `mix test` — Expected: PASS.

- [x] **Step 5: Stop for review.** Suggested message: `feat: Resolve claimed roles on native instances`.

---

### Task 9: Assignments and audit

**Files:**
- Create: `lib/authzura/assignments.ex`, `lib/authzura/native/audit.ex`
- Test: `test/authzura/assignments_test.exs`, `test/authzura/native/audit_test.exs`

**Interfaces:**
- Consumes: Task 6 `Session.with_role/3`, Task 1 schema, Task 4 `Store.source_config/1` (repo and prefix).
- Every function here also returns:
  - `{:error, :not_ready}` before the first generation;
  - `{:error, :not_native}` on a Hasura instance;
  - for `session/2` only, `{:error, :assignments_disabled}` on a native `:claims` instance.
- Produces: `Authzura.Assignments.session(instance :: atom(), opts :: keyword()) :: {:ok, Session.t()} | {:error, :forbidden | {:invalid_session, atom(), term()}}`.
  - Options: `tenant:`, `subject: {type, id}`, `requested_role:` (an id, or a name in the tenant), `vars:` (normalised with `aliases: :native`).
  - One statement with `expires_at IS NULL OR expires_at > statement_timestamp()`, through the source repo with logging off.
  - Selection rules exactly as §5. The result has `tenant` and `stamp: {instance, tenant}`.
  - It emits `[:authzura, :assignments, :resolve]` with `instance` and `result` (`:ok`, `:forbidden`, `:role_required`).
- Produces: `system_session(instance, opts) :: {:ok, Session.t()} | {:error, :forbidden}`. Options `role:` (a system role name) and `vars:`; stamped `{instance, :system}`; `tenant` is `nil`.
- Produces: `grant(instance, opts)`, `revoke(instance, opts)` and `revoke_subject(instance, opts)`.
  - Options: `tenant:`, `subject:`, `role:`, `expires_at:`, `actor:`, `reason:`, `multi:`.
  - With `multi: %Ecto.Multi{}`, each returns that multi with steps `{:authzura_assignment, n}` and `{:authzura_audit, n}`. Otherwise it runs a transaction and returns `{:ok, map()}`.
  - `revoke_subject/2` is idempotent, over all tenants unless `tenant:` is given.
- Produces: `list_for_subject(instance, opts)` and `list_for_role(instance, opts)`, each `{:ok, [map()]}`.
- Produces: `Authzura.Native.Audit.record(Ecto.Multi.t(), event :: map()) :: Ecto.Multi.t()` and `Audit.prune(instance :: atom(), before: DateTime.t()) :: {:ok, non_neg_integer()}`. `prune` runs through the deploy repo the caller passes as `repo:`.

- [x] **Step 1: Write failing tests** (`use Authzura.CommittedCase`):
  - one assignment → that role, stamped;
  - two assignments, none requested → `{:error, {:invalid_session, :role_required, _}}`;
  - an explicit `requested_role` that isn't assigned is refused, even with one assignment;
  - `expiry without writes`: `expires_at` 1 s ahead, sleep 1.1 s, refused;
  - revoke takes effect on the next call;
  - `revoke_subject` is idempotent;
  - each write leaves one audit row with actor and reason;
  - `audit rollback through Multi`: a host multi that fails after `grant` leaves neither the assignment nor its audit row;
  - a tenant role of another tenant fails to grant;
  - `grant against role delete`: two connections, the role deleted via SQL; afterwards no assignment references a missing role;
  - `system_session` refuses a tenant role;
  - `no subject id in logs or query telemetry`: capture the repo log and `[..., :query]` events during `session/2`;
  - `Audit.prune/2` deletes rows older than `before:` only.

- [x] **Step 2: Run:** `mix test test/authzura/assignments_test.exs test/authzura/native/audit_test.exs` — Expected: FAIL.

- [x] **Step 3: Implement.**

- [x] **Step 4: Run** the Step 2 command and `mix test` — Expected: PASS.

- [x] **Step 5: Stop for review.** Suggested message: `feat: Resolve and manage role assignments`.

---

### Task 10: Tenant role write API

**Files:**
- Create: `lib/authzura/roles.ex`
- Test: `test/authzura/roles_test.exs`

**Interfaces:**
- Every function also returns `{:error, :not_ready}` and `{:error, :not_native}` as in Task 9.
- Consumes: Task 4 `Store.source_config/1`, Task 3 `Validator.validate_permissions/3`, Task 5 `Derive.effective/3` and `strip_to_tenant_rules/3`, Task 9 `Audit.record/2`, Task 7 cache (for the read-back test).
- Produces (tenant roles only; `multi:` and audit as in Task 9, with step names `{:authzura_role, n}`):
  - `Authzura.Roles.create(instance, opts) :: {:ok, %{id: String.t(), lock_version: pos_integer()}} | {:error, {:invalid_role, [Diagnostic.t()]}}`.
    - Options: `tenant:`, `name:`, `base:` (a system role name), `permissions: [map()]` in the stored form, `actor:`.
  - `update(instance, opts)`.
    - Options: `id:`, `lock_version:`, `name:`, `permissions:`, `actor:`.
    - Returns `{:error, :stale}` on a lock mismatch.
    - `lock_version` is bumped on every change to the role or its permissions.
  - `delete(instance, opts)`: locks the role `FOR UPDATE` first, so no grant can land between listing and deleting. Assignments cascade, with one audit row per removed assignment plus one for the role.
  - `copy_from_base(instance, base: name) :: {:ok, [map()], [Diagnostic.t()]}`, via `strip_to_tenant_rules/3`.
  - `describe(instance, base: name) :: {:ok, %{tables: [%{table: Table.table_ref(), operations: [atom()], columns: [String.t()], session_variables: [String.t()]}]}}`.
  - Validation is `Derive.effective/3` plus `Validator` against the current system generation. Any diagnostic refuses the write.

- [x] **Step 1: Write failing tests:**
  - a hidden column in the filter → `{:error, {:invalid_role, _}}`;
  - create, then read via `Assignments.session/2` → narrowed rows;
  - two concurrent updates with the same `lock_version` → one `:stale`;
  - delete cascades and audits each assignment;
  - a tenant role named like a system role is refused;
  - `copy_from_base` strips an `exists` and reports it;
  - `describe` lists only the base's select columns.

- [x] **Step 2: Run:** `mix test test/authzura/roles_test.exs` — Expected: FAIL.

- [x] **Step 3: Implement.**

- [x] **Step 4: Run** the Step 2 command and `mix test` — Expected: PASS.

- [x] **Step 5: Stop for review.** Suggested message: `feat: Add the tenant role write API`.

---

### Task 11: Native migration helpers and generator

**Files:**
- Create: `lib/authzura/migration/steps.ex`. It holds the shared primitives only:
  - step direction and reversal;
  - normalised from/to comparison;
  - the mismatch and dependents error construction.
  
  They are extracted from `lib/authzura/sources/hasura/transition.ex` and `lib/authzura/sources/hasura/migration_runner.ex:263-325`. Dependent detection stays per backend (Hasura: document lists at `transition.ex:376-418`).
- Modify: `lib/authzura/sources/hasura/transition.ex`, `lib/authzura/sources/hasura/migration_runner.ex` (use `Steps`; public API and errors unchanged)
- Create: `lib/authzura/native/migration.ex`, `lib/authzura/native/migration/runner.ex`, `lib/mix/tasks/authzura.gen.native_migration.ex`
- Test: `test/authzura/native/migration_test.exs`, `test/mix/authzura_gen_native_migration_test.exs`. Existing `test/authzura/migration_test.exs` and `test/authzura/migration_baseline_test.exs` stay green.

**Interfaces:**
- Produces: `use Authzura.Native.Migration`, which imports the helpers below.
  - Addresses: `{:role, name}`, `{:permission, role, table, op}`, `{:relationship, table, kind, name}`, `{:tracked_table, table}`, `{:tracked_function, function}`, `{:function_permission, function, role}`.
  - Stored values: the row's columns as a string-keyed map, without keys implied by the address. A role's value includes `"id"`; JSON columns keep the stored shapes.
  - Helpers: `replace_role(name, from:, to:)`, `replace_permission(role, table, op, from:, to:)`, `replace_relationship(table, kind, name, from:, to:)`, `replace_tracked_table(table, from:, to:)`, `replace_tracked_function(function, from:, to:)`, `replace_function_permission(function, role, from:, to:)`, `transition([{address, keyword()}])`. Each returns what `Ecto.Migration.execute/2` returns, exactly as the Hasura helpers do (`lib/authzura/migration.ex:98-105`): up and down functions, so they work in `change/0` and roll back.
  - `transition/1` runs in the migration's transaction:
    1. `SET LOCAL authzura.system_write = 'on'`;
    2. lock the affected role rows `FOR UPDATE`;
    3. compare every `from:`;
    4. apply every step;
    5. validate the **whole** resulting system partition once, through `Sources.Native.load_current_transaction/1` and `Validator`.
  - It refuses `:mismatch`, `:has_dependents` (dropping a role with assignments or tenant roles, on up and on down) and `:has_dependents` for a tracked table with permissions. Errors are `Authzura.Migration.Error`. A rollback that restores a role restores its `"id"`.
- Produces: `mix authzura.gen.native_migration NAME --repo Repo [--role name] [--permission role:s.t:op] [--relationship s.t:kind:name] [--table s.t] [--drop]`. It is an Igniter task that prefills `from:` from live rows; `--drop` adds dependents, as the Hasura generator does.

- [x] **Step 1: Write failing tests:**
  - an up/down round trip restores exact rows, including the role id;
  - a `from:` mismatch refuses and writes nothing;
  - dropping a role with an assignment refuses on up;
  - rolling back a creating migration after a grant refuses;
  - a reserved-name collision raises;
  - an intermediate invalid state inside one `transition/1` succeeds when the final state validates;
  - the generator's `from:` equals the live row;
  - existing Hasura migration tests are unchanged.

- [x] **Step 2: Run:** `mix test test/authzura/native/migration_test.exs test/mix/authzura_gen_native_migration_test.exs test/authzura/migration_test.exs test/authzura/migration_baseline_test.exs` — Expected: new FAIL, existing PASS.

- [x] **Step 3: Extract `Authzura.Migration.Steps`.** Re-run the two existing migration test files — Expected: PASS.

- [x] **Step 4: Implement** the native helpers and the generator.

- [x] **Step 5: Run** the Step 2 command and `mix test` — Expected: PASS.

- [x] **Step 6: Stop for review.** Suggested message: `feat: Add native policy migrations`.

---

### Task 12: Equivalence, side channels, privileges, docs

**Files:**
- Create: `test/integration/native_equivalence_test.exs`, `test/integration/native_side_channel_test.exs`, `test/integration/native_privileges_test.exs`
- Create: `docs/guides/native.md`
- Modify: `docs/guides/configuration.md`, `docs/guides/querying.md`, `docs/guides/security.md`, `README.md`, `mix.exs` (docs extras)
- Test: `test/readme_examples_test.exs` covers any new Elixir examples

**Interfaces:** Consumes everything above. Produces no new API.

- [x] **Step 1: Equivalence test.** Write the Hasura fixture's system roles natively through `NativeFixture`. For a fixed set of reads (root, preload, input, `get`), assert identical rows and identical error **classes** (the reason tag, via `Telemetry.reason_class/1`) from both instances. Error paths differ by design (`_eq` against `eq`).

- [x] **Step 2: Side-channel tests.** Reuse the raising LIKE operator and matched controls from `test/integration/fence_guarantee_test.exs:75-94,220-225`:
  - a tenant filter evaluated only behind the fence succeeds, while its matched control without the fence raises on a hidden row;
  - hidden-row writes: an update through a tenant role whose fenced filter matches only rows the base cannot select affects 0 rows, and its check never runs on them;
  - a preload `order_by` on a column hidden from the base is refused.

- [x] **Step 3: Privileges test.** Create three Postgres roles in the test: runtime, tenant-writer and deploy, with the grants in spec §8. Connect as each through a supervised repo started with `Keyword.merge(Repo.config(), username: ..., password: ...)`, the pattern of `test/support/repo.ex:36-44`.
  - The runtime role can resolve sessions and read, but cannot write policy.
  - The tenant writer can use `Roles` and `Assignments`. Its writes still bump `policy_versions` (`SECURITY DEFINER` trigger).
  - It cannot, because of the grants:
    - write `relationships`, `tracked_tables`, `tracked_functions` or `function_permissions`;
    - `UPDATE` or `DELETE` `audit_events`.
  - Without `SET LOCAL`, the guard refuses its writes to a system row of `roles` or `permissions`. The test also shows that **with** `SET LOCAL authzura.system_write = 'on'` the write succeeds. That pins the documented limit (the guard protects against accidents, not privilege abuse), so the docs cannot drift from it.
  - The deploy role can run a native migration and `Audit.prune/2`.

- [x] **Step 4: Run:** `mix test test/integration/native_equivalence_test.exs test/integration/native_side_channel_test.exs test/integration/native_privileges_test.exs` — Expected: PASS. Fix any defect found in the owning task's code.

- [x] **Step 5: Docs.** `native.md` covers:
  - installation, with an explicit `version:` in host migrations;
  - upgrades and mixed-version deploys;
  - `down` refusing while policy data exists;
  - the filter and preset formats;
  - system roles via migrations, and the system-write guard;
  - tenant roles;
  - assignments, both modes, and `system_session/2`;
  - LiveView re-resolution;
  - the revocation bound inside a caller's `REPEATABLE READ` transaction;
  - cross-repo limits on sharing a transaction with `revoke_subject/2`;
  - `subject_id` stability, audit pruning, and the `cs`/`cd` difference from PgRest.

  `security.md` gains the three-role grants and replaces the stale "writes are never enforced" text. `README.md` gets one paragraph and a link: the native source adds the `authzura` schema; the Hasura source adds none. Every Elixir example must run under `test/readme_examples_test.exs`.

- [x] **Step 6: Run:** `mix test && mix docs && mix quality` — Expected: PASS, and `mix docs` prints no warnings.

- [x] **Step 7: Stop for review.** Suggested message: `docs: Document the native source`.
