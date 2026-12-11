DROP TABLE $SCHEMA$.policy_versions;

--SPLIT--

DROP TABLE $SCHEMA$.audit_events;

--SPLIT--

DROP TABLE $SCHEMA$.user_roles;

--SPLIT--

DROP TABLE $SCHEMA$.function_permissions;

--SPLIT--

DROP TABLE $SCHEMA$.relationships;

--SPLIT--

DROP TABLE $SCHEMA$.permissions;

--SPLIT--

DROP TABLE $SCHEMA$.tracked_functions;

--SPLIT--

DROP TABLE $SCHEMA$.tracked_tables;

--SPLIT--

DROP TABLE $SCHEMA$.roles;

--SPLIT--

DROP FUNCTION $SCHEMA$.reserve_role_name();

--SPLIT--

DROP FUNCTION $SCHEMA$.roles_immutable();

--SPLIT--

DROP FUNCTION $SCHEMA$.user_roles_tenant();

--SPLIT--

DROP FUNCTION $SCHEMA$.system_write_guard();

--SPLIT--

DROP FUNCTION $SCHEMA$.version_bump();
