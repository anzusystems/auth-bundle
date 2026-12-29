## Unreleased

### Features
* Refused tokens on the MCP firewall and on `/oauth/token` and created and revoked connections are recorded in the API log of common-bundle (`authFailure`, `connection`), with the new reason `missingToken` for a request without a bearer token.
* `PersonalAccessTokenController`: `GET /personal-access-token/user/{userId}` lists the active personal access tokens of a user for `auth_mcp_manageConnections`; `PATCH /personal-access-token/{id}/revoke` revokes an own token, or another user's token with `auth_mcp_manageConnections`.
* `POST /api/mcp/leaked-tokens` takes a leaked token in a JSON body and revokes its connection when the token is the current one. It answers 202 for every well-formed body, also when the token is unknown.
* `POST /api/mcp/leaked-tokens/github` takes signed reports of the GitHub Secret Scanning Partner Program and revokes the current tokens. New options `mcp_oauth.leaked_token.github.http_client` (default `http_client`) and `mcp_oauth.leaked_token.github.cache_pool` (default `cache.app`) for the keys of GitHub; the pool must be shared by all instances of the application.
* A connection stores whether its redirect URI is a loopback address (`redirectUriLoopback`); connections created before this version have null.
* New optional section `api_alert`: an alert engine over the hourly API usage summary of common-bundle. It runs the rules of the host in `anzu:api-usage:process`, keeps one open alert per rule and connection, warns the owner, and revokes the connection when the setting of the rule asks for it. [API alerts](src/Resources/doc/api_alerts.md) describes the rules, the evidence and the lifecycle of an alert.
* Options `api_alert.entity_class`, `api_alert.rule_setting_entity_class`, `api_alert.protected_roles` (owners never disconnected automatically, default `[]`), `api_alert.history_days` (at least 7, default 30), `api_alert.learning_days` (lower than `history_days`, default 7) and `api_alert.history_cache_pool` (default null). The cache pool stores PHP objects, so it must be empty after every release, e.g. a pool with a prefix per release.
* An alert rule is a service of the host with the repeatable attribute `#[AsApiAlertRule(channel: ApiLogChannel::Mcp)]` that implements `ApiAlertWindowRuleInterface`, evaluated for each connection after every recompute, or `ApiAlertRevocationRuleInterface`, which reports a kind of revocation. Its `getDefinition()` returns an `ApiAlertRuleDefinition` with the severity, the switches `ownerNotify` and `autoDisconnect` (`ApiAlertRuleSwitch`) and the parameters, cases of an enum that implements `ApiAlertParamInterface`.
* A window rule builds its findings with `ApiAlertFinding::createForHour()` and `ApiAlertComparison::createThreshold()`, `createNewValues()` and `createObserved()`; `ApiAlertConnectionActivity` has the computations rules share, such as `resolveBaseline()` and `findNewCountries()`.
* The owner confirms the listed values of an alert, such as countries or networks. A later finding with a value they have not confirmed, or with more than 10 values, clears the confirmation and warns the owner again when the rule has `ownerNotify`. While the confirmation holds, the connection is not disconnected automatically.
* New `ApiAlertNotifierInterface` for the notifications of the host: `notifyEscalated()`, `notifyAutoDisconnected()`, `notifyAutoDisconnectFailed()`, `notifyConnectionRevoked()`, `notifyOwnerWarning()` and `notifyRuleChanged()`. `NoopApiAlertNotifier` is the default; alias your own implementation, which must not throw.
* `ApiAlertNotificationFacade` logs a warning with every escalation, automatic disconnect and failed automatic disconnect (`LOG_MESSAGE_ESCALATED`, `LOG_MESSAGE_AUTO_DISCONNECTED`, `LOG_MESSAGE_AUTO_DISCONNECT_FAILED`).
* Services for the admin API of the host, which check no permissions: `ApiAlertRepository::findByFilter()` with an `ApiAlertFilterDto`, `findAllVisibleToOwner()` with an `ApiAlertMyFilterDto` and `countOpenBySeverity()`; `ApiAlertFacade::resolve()` and `confirmByOwner()`; `ApiAlertRuleFacade::listRules()` and `update()`. New error codes `api_alert_not_open`, `api_alert_rule_not_editable` and `entity_changed_meantime`.
* A personal access token belongs to an API log channel (`channel`, `mcp` by default). `PersonalAccessTokenAuthenticator` takes the channel it accepts as `$channel`, so a host can register a second service for another API; a token of another channel is refused with the new reason `channelMismatch`. Outside the `mcp` channel its entry point records `missingToken`, and `$loggedRouteParams` names the route parameters saved with a refusal.
* A personal access token can be limited to IP addresses and CIDR ranges (`allowedIps`, at most 20). Another address is refused with the new reason `ipNotAllowed`.
* `PersonalAccessTokenFacade::create()` takes `channel`, `allowedIps` and `maxActive`. A token outside the `mcp` channel always has a selector, also with `token_format: old`.
* New `PersonalAccessTokenFacade::regenerate()` replaces a token with a new one of the same settings and lets the old one work for the given number of days.
* New `PersonalAccessTokenRefusedException` with a `PersonalAccessTokenRefusalReason`: too many active tokens, a revoked token or a replaced token.
* `anzu:personal-access-token:notify-expiring` notifies the owners of `ext` tokens 30, 7 and 1 day before the end and skips replaced tokens.
* New `ApiAlertRuleSwitch::OptionalOn`: an admin can change the switch and it is on by default; `ApiAlertRuleDto` has `ownerNotifyDefault`. `ApiAlertWindowHour` has the number of `errors` and `ApiAlertParamUnit` a new `Percent`.
* New `OAuth2HttpClient::createSsoUser()` with the option `authorization.oauth2.user_create_url`. `getSsoUserInfoByEmail()` throws the new `SsoUserNotFoundException` for 404, a child of `UnsuccessfulUserInfoRequestException`.

### Changes
* BC change: requires `anzusystems/common-bundle` ^13.0 and `ext-openssl`.
* BC change: add the nullable `redirect_uri_loopback` BOOLEAN column to the connection table with a migration.
* BC change: with `mcp_oauth` enabled, import the routes of `PersonalAccessTokenController` with the prefix of the admin API and of `McpLeakedTokenController` without a prefix. Both controllers are registered only with that section.
* BC change: add a firewall for `^/api/mcp/leaked-tokens` with `security: false` before the MCP firewall, and an `access_control` rule `^/api/mcp/leaked-tokens` with `PUBLIC_ACCESS` before the rule for `^/api/mcp`.
* BC change: add the prefix `/api/mcp/leaked-tokens` to the request filter of Sentry `before_send` and `before_send_transaction`, next to `/oauth/`.
* BC change: the info log `MCP token refused.` names the token kind `tokenKind` instead of `tokenType`, and the connection `credentialType` and `credentialId` instead of `tokenId`.
* BC change: the info log of a refused token follows the limit of `anzu_systems_common.api_log.rejected_request_rate_limiter` per connection and client network, or per network alone, instead of `mcp_oauth.rate_limiter`. Without the option every refusal is logged; a refused refresh token on `/oauth/token` is always logged. `McpOAuthRateLimiter::isAcceptedForTokenFailureLog()` and `McpOAuthRateLimiter::TOKEN_FAILURE_LOG_KEY_PREFIX` are removed.
* BC change: `McpOAuthGrantFacade::revoke()` and `PersonalAccessTokenFacade::revoke()` take a `McpConnectionRevocationCause` as a second argument (`createByUser()`, `createReuse()`, `createLeak()`, `createAuto()`). `McpOAuthGrantManager::revoke()` and `PersonalAccessTokenManager::revoke()` return whether they revoked the connection, and the latter has no `$flush` argument.
* BC change: `McpTokenFailure` carries the connection instead of `tokenId` and `clientId`, and its `kind` is nullable. `PersonalAccessTokenAuthenticator`, `McpOAuthAccessTokenAuthenticator`, `McpOAuthTokenFacade`, `McpOAuthGrantFacade`, `PersonalAccessTokenFacade` and `McpOAuthGrantFactory` have changed constructor arguments; they are autowired.
* BC change: to enable `api_alert`, add entities that extend `AbstractApiAlert` and `AbstractApiAlertRuleSetting` with the tables, indexes and unique index of [API alerts](src/Resources/doc/api_alerts.md#entities) and a migration, with the collation `utf8mb4_bin` of the column `credential_name`, and set `anzu_systems_common.api_log.usage_hourly_entity_class`.
* `/oauth/token` keeps its request body out of the application log (`excludeContentFromLogs`).
* `PersonalAccessTokenFacade::create()` trims the name of the token, so a name of white space only is refused as empty (`error_field_empty`).
* BC change: requires `anzusystems/common-bundle` ^13.1.
* BC change: add the columns `channel` (VARCHAR NOT NULL DEFAULT 'mcp'), `allowed_ips` (JSON, nullable) and `replaced_at` (DATETIME, nullable) to the personal access token table with a migration.
* BC change: `PersonalAccessTokenRepository::findAllActiveByUserId()` takes the channel as its second argument, and `ApiAlertWindowHour` has a new required argument `errors`.
* `PersonalAccessTokenController` lists and revokes only tokens of the `mcp` channel.
* Revocation rules of API alerts run in the channel of the revoked connection.
* The sections of the README on personal access tokens, OAuth for MCP clients and API alerts are separate files in `src/Resources/doc/`.
* Before a revert to an older version revoke the tokens outside the `mcp` channel and the tokens with `allowedIps`: the older version accepts both in the MCP API from any address. After the revert delete the API alerts with the channel `ext`, the older version cannot load them.

## [8.0.0](https://github.com/anzusystems/auth-bundle/compare/7.1.1...8.0.0) (2026-12-16)

### Features
* Tokens have the format `anzu_pat_{selector}_{secret}`, `anzu_mat_…` and `anzu_mrt_…`: a selector of 16 and a secret of 64 lower-case hex characters. The stored hash is an HMAC-SHA256 of the token kind, the selector, the user id and the secret with the server key, so a database or Redis dump alone gives no token, and a row moved to another user no longer verifies.
* New option `personal_access_token.token_format` (`old` or `new`, default `new`). `old` issues tokens in the format of 7.x and reads both formats, so a host can deploy before it switches. A client of `mcp_oauth.registration.clients` with `rotate_refresh_token: false` gets tokens of the new format also with `old`.
* An access token of the new format is kept on its connection in the database, not in Redis. Only the latest access token of a connection is valid, and Redis down no longer blocks a request with such a token.
* A refused personal access token, access token or refresh token is logged at info level with a reason code (`malformedToken`, `unknownToken`, `invalidSecret`, `legacyTokenRejected`, `revoked`, `expired`, `userDisabled`, `clientMismatch`, `resourceMismatch`), the token type and the ids of the token, the user and the client, never the token. Refused tokens without a stored row are logged within the rate limit of the client IP when `mcp_oauth` is enabled.
* New optional section `mcp_oauth.registration` with a list of `clients`, each with a fixed `client_id`, a `client_name`, a `redirect_uri_prefix` and `rotate_refresh_token` (default `true`). The `client_id` values are unique and no prefix starts with another one.
* `POST /oauth/register` (RFC 7591) answers the `client_id` and `client_name` of the client whose prefix, followed by one path segment of 1 to 128 letters, digits, `_` and `-`, makes a redirect URI of the request, and lists only the redirect URIs of that client; it answers `invalid_redirect_uri` for redirect URIs of no client or of two clients. It stores nothing and is rate-limited and kept out of the audit log like `/oauth/token`.
* The authorization server metadata name `/oauth/register` as `registration_endpoint` only when `mcp_oauth.registration` is enabled.
* The registration log keeps strings up to 512 characters and lists up to 10 items; another type is logged by its type name.
* A connection whose client ID is a client of `mcp_oauth.registration.clients` with `rotate_refresh_token: false` does not rotate its refresh token, also with the registration disabled, so the client stays configured while it has connections: a refresh returns the same refresh token, extends it by `refresh_token_lifetime` up to the end of the connection, and answers `503 temporarily_unavailable` when another refresh of the connection won at the same moment. Every such refresh is logged at info level with the client IP, and a refresh before half of the previous access token lifetime also at warning level.
* `McpOAuthParameters` carry the client IP of the token request.

### Changes
* A refresh token with a known selector and a wrong secret answers `invalid_grant` without revoking the connection; only a secret the connection really issued (the previous one or one from the rotated list) revokes it after the grace period, or within it when the connection verified an access token or rotated again since that rotation and `token_format` is `new`. Its warning reads `MCP OAuth connection revoked: a rotated refresh token was used again.`
* Every HMAC input starts with its purpose, so a value computed for one purpose never matches another.
* `/oauth/token` refuses an authorization code that is not 64 lower-case hex characters before it reads Redis.
* The client metadata cache keeps documents signed with the server key under a new key prefix; a changed entry is dropped and the document fetched again.
* A client metadata document whose `grant_types` is not a list of strings is refused, the same rule as for `/oauth/register`.
* `McpOAuthAccessTokenAuthenticator` answers 503 for Redis down only for an access token of the old format with `token_format: old`.
* The size limit of a client metadata document moved to `McpOAuthClientMetadataDto::MAX_DOCUMENT_BYTES` and also limits the body of `/oauth/register`.
* BC change: `AbstractPersonalAccessToken::hashToken()` and `AbstractMcpOAuthGrant::hashToken()` are removed. Tokens are created, hashed and parsed by `McpTokenUtil`, which needs the server key.
* BC change: the new option `personal_access_token.token_hash_key` is required when `personal_access_token` is enabled: a secret of at least 64 characters, the same for every process of the host, for example `%env(AUTH_TOKEN_HASH_KEY)%`. A missing or shorter value fails when a token is created or verified. A new value invalidates every token of the new format and every authorization flow in progress.
* BC change: add the nullable `selector` CHAR(16) with a unique index to the personal access token table, and `selector` CHAR(16) with a unique index, `access_token_hash` CHAR(64) and `access_token_expires_at` DATETIME, all nullable, to the connection table with a migration. Give every existing connection a random selector of 16 lower-case hex characters, in MySQL `LOWER(HEX(RANDOM_BYTES(8)))`.
* BC change: with `token_format: new` only the latest access token of a connection is valid. A process that still calls with the previous access token after another process refreshed the connection gets 401.
* BC change: with `token_format: new` an access token of the old format (`anzu_mat_` and 64 hex characters, kept in Redis) is refused with 401, and the client refreshes it. Keep `token_format: old` until every process of the host runs this version, and do not go back to an earlier version after the switch: it refuses every token of the new format.
* BC change: authorization codes and authorization requests in Redis are keyed and signed with the server key. A code or request written by an earlier version counts as missing, so an authorization flow in progress during the upgrade fails once.
* BC change: removed `PersonalAccessTokenRepository::findOneActiveByTokenHash()` (use `findOneBySelector()` or `findOneByTokenHash()`, both without a status filter), `PersonalAccessTokenFacade::TOKEN_BYTES_LENGTH`, `McpOAuthSecretFactory::createAccessToken()` and `createRefreshToken()`, `McpOAuthCodeStore::consumeOneByCodeHash()` (now `consumeOneByCode()` with the plain code, and `create()` takes the plain code), `McpOAuthClientMetadataClient::MAX_DOCUMENT_BYTES` and `AbstractMcpTokenAuthenticator::assertUserEnabled()`. `McpOAuthGrantFactory::createFromCode()` takes the selector and the access token hash, and `McpOAuthGrantManager::rotateRefreshToken()` takes the selector, the access token hash and the access token expiration. `PersonalAccessTokenAuthenticator`, `McpOAuthAccessTokenAuthenticator`, `PersonalAccessTokenFacade`, `McpOAuthTokenFacade`, `McpOAuthAuthorizationFacade`, `McpOAuthCodeStore`, `McpOAuthAuthorizationRequestStore`, `McpOAuthRedirectUriChecker`, `McpOAuthClientResolver` and `McpOAuthServerController` have new constructor arguments; they are autowired. `McpOAuthConfiguration` has two new arguments of the registration, `registrationEnabled` and `registrationClients` (a list of `McpOAuthRegisteredClient`), both with defaults.

## [7.1.1](https://github.com/anzusystems/auth-bundle/compare/7.1.0...7.1.1) (2026-12-10)

### Changes
* A client ID metadata document that names another `token_endpoint_auth_method` than `none` is accepted when its `token_endpoint_auth_methods_supported` lists `none`. The token endpoint authenticates no client, so ChatGPT, whose document names `private_key_jwt` and lists `none`, is no longer refused as an unsupported application. A document without `none` is still refused.

## [7.1.0](https://github.com/anzusystems/auth-bundle/compare/7.0.0...7.1.0) (2026-12-10)

### Changes
* `ApiTokenAuthenticator` is now an entry point. A request without an `Authorization` header to a firewall that uses it alone answers 401 with the same body as a rejected token; before, it answered 500 ("Full authentication is required to access this resource."). A firewall that combines it with another authenticator that is an entry point must set `entry_point`.

## [7.0.0](https://github.com/anzusystems/auth-bundle/compare/6.1.0...7.0.0) (2026-12-07)

### Features
* New opt-in `mcp_oauth` config section: an OAuth 2.1 authorization server for the MCP endpoint of the application. MCP clients find it through `/.well-known/oauth-protected-resource` (RFC 9728) and `/.well-known/oauth-authorization-server` (RFC 8414), register through a client ID metadata document from an allowlisted host, and connect without a personal access token.
* `/oauth/authorize` binds the flow to the browser that started it with the `__Host-anzu_mcp_oauth` cookie and sends the user to the consent page of the host admin (`consent_url`). `/oauth/authorize/complete` issues the code only when the cookie and the one-time `approval` secret of the decision both match.
* `/oauth/token` exchanges the code with PKCE (S256) for an access token `anzu_mat_…` (1 hour by default, kept in Redis) and a refresh token `anzu_mrt_…`.
* The refresh token rotates on every use and expires 30 days after its last use by default. A refresh token used again more than 60 seconds after its rotation revokes the connection.
* A connection ends 90 days after the consent by default.
* New `AbstractMcpOAuthGrant` mapped superclass. The host subclasses it, owns the table and its indexes (`IDX_user_revokedAt`, `IDX_revokedAt_expiresAt` for `anzu:mcp-oauth:notify-expiring`) and adds a migration.
* New `McpOAuthAccessTokenAuthenticator`: it accepts `anzu_mat_` tokens with the tools of the consent on `TOOL_SCOPE_ATTRIBUTE`, as personal access tokens do, and as entry point answers 401 with `resource_metadata` and `scope` in `WWW-Authenticate`.
* New `McpPermission` with the permissions `auth_mcp_connect` (read and approve a consent request, list the tools to grant), `auth_mcp_connectWithWriteTools` (write tools in the list, in the consent and in every request of a connection) and `auth_mcp_manageConnections` (list and revoke connections of other users), voted by the new `McpVoter`. "Owner only" counts as allowed. A request authenticated by a personal access token or an OAuth access token gets none of them, a super admin included. A host may use `auth_mcp_connect` as its rule for who may use MCP; on an MCP request it checks it with `isGrantedForUser()` or the user's resolved permissions, not with `isGranted()` or `access_control`.
* New admin routes from `McpOAuthAuthorizationRequestController` (read, approve and deny a consent request) and `McpOAuthGrantController` (list own connections, list the tools to grant, revoke an own connection). Denying needs no permission. Listing and revoking own connections need none either. `GET mcp-oauth-grant/user/{userId}` (`auth_mcp_oauth_grant_get_list_by_user`) lists the active connections of another user and revoke accepts them with `auth_mcp_manageConnections`; without it a connection of another user answers 404. Revoking writes with an update query that raises the locking version, so a refresh of the connection at the same time cannot fail the revoke and answers `invalid_grant` itself.
* `GET mcp-oauth-grant/tools` (`auth_mcp_oauth_grant_get_tools`) returns the tools the current user may grant, in the shape of the removed `GET personal-access-token/tools`; write tools only with `auth_mcp_connectWithWriteTools`.
* `PATCH mcp-oauth-grant/{id}/tools` (`auth_mcp_oauth_grant_update_tools`) changes the tools of an own active connection without a new consent flow. It takes the body of approve and checks the tools the same way. It needs `auth_mcp_connect`, and `auth_mcp_connectWithWriteTools` for write tools. A connection of another user, a revoked or an expired one answers 404, also with `auth_mcp_manageConnections` and for a super admin. It writes the tools with an update query that leaves the locking version alone, so a refresh of the connection at the same time still succeeds. The change is logged at info level with the previous and the new tools.
* `McpOAuthAccessTokenAuthenticator` gives a connection its write tools only while its user holds `auth_mcp_connectWithWriteTools` or is a super admin, and updates its `lastUsedAt` at most once in 5 minutes with an update query that leaves the locking version alone.
* `allowed_hosts` takes a list or an env placeholder such as `%env(csv:MCP_OAUTH_ALLOWED_CLIENT_HOSTS)%`; `McpOAuthConfiguration` refuses a list without any host, or with an entry that is not a host name, when the service is built.
* New `McpOAuthGrantNotifierInterface` (no-op by default) told about a new connection, and the daily `anzu:mcp-oauth:notify-expiring` command that tells it about connections ending in 7 days or in 1 day.
* The error pages of the authorization flow come from `@AnzuSystemsAuth/McpOAuth/error.html.twig`; a host translates them by overriding the template.
* The required `mcp_oauth.rate_limiter` option takes the id of a rate limiter factory (`limiter.<name>` of a `framework.rate_limiter` entry).
* The section requires `symfony/twig-bundle` (error pages), `symfony/http-client` (client metadata documents) and `symfony/rate-limiter`.
* `/oauth/authorize`, `/oauth/authorize/complete` and `/oauth/token` consume the limiter per client IP, an IPv6 client by its /64 network. Over the limit the pages answer 429 with the new `tooManyRequests` error page and `/oauth/token` answers 429 with `temporarily_unavailable`, both with `Retry-After`.
* When the lock of the rate limiter cannot be acquired or released, the request goes on without a limit and a warning is logged.
* `PersonalAccessTokenAuthenticator` and `McpOAuthAccessTokenAuthenticator` put a common-bundle `McpConnection` on the security token (`PersonalAccessTokenAuthenticator::MCP_CONNECTION_ATTRIBUTE`): the id and the name of the personal access token, or the id of the OAuth connection with the client ID and the client name of its consent. `McpConnectionProvider` is registered as common-bundle's `McpConnectionProviderInterface`, so the MCP tool call log names the connection.
* `AbstractPersonalAccessToken::getMcpConnection()` and `AbstractMcpOAuthGrant::getMcpConnection()` return that value.

### Changes
* Requires `anzusystems/common-bundle` 12.3, whose error handler keeps `Retry-After` on the 503 of `McpOAuthAccessTokenAuthenticator` when Redis is down.
* BC change: the management API of personal access tokens is removed: `PersonalAccessTokenController` and its routes `auth_personal_access_token_get_list`, `_get_tools`, `_create`, `_revoke` and `_update_tools`. Tokens are issued and managed only with the `anzu:personal-access-token:*` commands. Remove the route import from the host.
* BC change: `PersonalAccessTokenPermission`, `PersonalAccessTokenVoter` and the permissions `auth_personalAccessToken_create`, `_createWithWriteTools`, `_read` and `_revoke` are removed. A host renames stored grants `auth_personalAccessToken_create` to `auth_mcp_connect` and `auth_personalAccessToken_createWithWriteTools` to `auth_mcp_connectWithWriteTools`, drops `_read` and `_revoke`, and declares the resource `auth_mcp` instead of `auth_personalAccessToken` in its permission config.
* BC change: the `personal_access_token.create_role` option and `PersonalAccessTokenPermission::ROLE_MCP` are removed; remove the option from the host config. Nothing in the bundle checks a role.
* BC change: `PersonalAccessTokenFacade::createGranted()` and `PersonalAccessTokenCreateDto` are removed; `create()` stays.
* BC change: `PersonalAccessTokenFacade` requires the new `PersonalAccessTokenGrantableToolsValidator` (autowired); code constructing it by hand has to change.
* `/oauth/token`, approve and deny are excluded from the audit log, and an unexpected error of `/oauth/token` is logged without the request body.
* A new connection is logged at info level and a connection revoked after a reused refresh token at warning level, both without tokens. A refresh that lost a race with another refresh of the connection, and a rotated refresh token used again within the grace, are logged at info level; the access token issued to the lost refresh is deleted.

## [6.1.0](https://github.com/anzusystems/auth-bundle/compare/6.0.0...6.1.0) (2026-11-16)

### Features
* Personal access tokens keep the read tools declared with `#[AsMcpTool(explicitGrant: true)]` in a list of their own, `explicitReadTools` (`list<string>`, `[]` gives none). `readTools` now holds only the other read tools, so a token can keep every read tool, also ones added later (`readTools: null`), and still get an `explicitGrant` tool by name. Add the nullable JSON column `explicit_read_tools` with a migration.
* `POST personal-access-token` accepts `explicitReadTools`, a missing field is read as `[]`. Every response with a token returns it. A name that is not an `explicitGrant` read tool of the MCP configuration, or one whose mapped permission the creator does not hold, answers 422 on `explicitReadTools`.
* `PersonalAccessTokenFacade::create()` takes `array $explicitReadTools = []` as its last parameter.
* `PersonalAccessTokenAuthenticator` passes `explicitReadTools` to `McpToolScope` as `explicitToolNames`.
* New `PersonalAccessTokenToolResolver::resolveExplicitReadToolNames()`, and the `explicitTools` option of the `PersonalAccessTokenTools` constraint.
* `anzu:personal-access-token:create` takes the repeatable `--explicit-read-tool` and prints the explicit read tools. `anzu:personal-access-token:list` shows them in a column of their own.
* New `PUT personal-access-token/{id}/tools` route (`auth_personal_access_token_update_tools`) replaces `readTools`, `explicitReadTools` and `writeTools` of a token. The name, the expiration and the token value stay. The body is the new `PersonalAccessTokenToolsUpdateDto`; `writeTools` is required, a missing `readTools` is read as `null`, which gives the token every read tool, and a missing `explicitReadTools` as `[]`.
* The route needs `auth_personalAccessToken_create` with the create role, and `auth_personalAccessToken_createWithWriteTools` when `writeTools` is not empty. The owner of the token or a super admin may change it. No new permission.
* `PersonalAccessTokenFacade::updateTools()` answers 422 on `revokedAt` for a revoked token and on `expiresAt` for an expired one, and 422 on `readTools`, `explicitReadTools` or `writeTools` for a tool whose mapped permission the owner of the token does not hold, also when a super admin changes the token.
* New `anzu:personal-access-token:update-tools <id>` command with `--write-tool`, `--read-tool`, `--explicit-read-tool`, `--no-read-tools` and `--all-read-tools`. Exactly one of `--read-tool`, `--no-read-tools` and `--all-read-tools` is required with any tool option, because the new tools replace the old ones; `--all-read-tools` sets `readTools` to `null`. Unlike `anzu:personal-access-token:create` it checks the permissions of the owner.
* Run in a terminal without any of these options, `anzu:personal-access-token:update-tools` shows the token and asks for the new tools: the read tools (all, selected or none), the explicit read tools and the write tools, each offered from the tools the owner may grant, with the current choice as the default answer. It shows the change and saves it after a confirmation. Run without any of these options where it cannot ask (`--no-interaction`, or no terminal), it saves nothing and fails with a message that names the options; with `--quiet` it fails without the message.
* A change of the tools is logged as `Personal access token tools updated.` with the previous and the new lists.
* New `AbstractPersonalAccessToken::isExpired()`.

### Changes
* BC change: `readTools` no longer accepts a tool declared with `explicitGrant`; name it in `explicitReadTools`. Validation fails on `readTools` otherwise.
* BC change: a token that names an `explicitGrant` tool in `readTools` no longer gets it. Move such names from `read_tools` to `explicit_read_tools` in the migration that adds the column.
* BC change: `PersonalAccessTokenToolResolver::resolveReadToolNames()` leaves out the `explicitGrant` tools.
* BC change: `anzusystems/common-bundle` requirement raised to `^12.1` (`McpToolAccessChecker::getPermittedToolNamesForUser()`, `McpToolScope::$explicitToolNames`).
* After a rollback to a version without `explicitReadTools`, a token loses its `explicitGrant` tools until the new version is back.

## [6.0.0](https://github.com/anzusystems/auth-bundle/compare/5.2.1...6.0.0) (2026-11-10)

### Features
* Personal access tokens say which MCP tools they may use, fixed at creation: `writeTools` (`list<string>`, `[]` is a read-only token) and `readTools` (`?list<string>`, `null` keeps every read tool the user may use). The management API accepts and returns both. Every name must be a tool of that kind in the MCP configuration, listed once, otherwise validation fails on that field. Add the columns with a migration.
* Creating a token with at least one write tool through the management API requires the new `auth_personalAccessToken_createWithWriteTools` permission (`PersonalAccessTokenPermission::PERSONAL_ACCESS_TOKEN_CREATE_WITH_WRITE_TOOLS`) on top of `auth_personalAccessToken_create`.
* `PersonalAccessTokenFacade::createGranted()`, used by the management API, answers 422 on `readTools` or `writeTools` for a tool whose mapped permission the creator does not hold. The console command uses `create()`, which checks the configuration only.
* New `GET personal-access-token/tools` route (`auth_personal_access_token_get_tools`), allowed with `auth_personalAccessToken_create`, returns the MCP tools the current user may grant, with `writeTool`, `category` and `explicitGrant`.
* A read tool declared with `#[AsMcpTool(explicitGrant: true)]` is not part of `readTools: null`; a token gets it only when `readTools` names it. The tools route marks it with `explicitGrant: true`, so a creation form can leave it out of "every read tool" and send a list when the user picks it.
* `PersonalAccessTokenAuthenticator` puts a common-bundle `McpToolScope` on the security token under `TOOL_SCOPE_ATTRIBUTE`. The new `PersonalAccessTokenToolScopeProvider` is registered as common-bundle's `McpToolScopeProviderInterface`, so the MCP server hides and refuses the other tools. It throws a `LogicException` when the attribute is not a `McpToolScope`.
* `anzu:personal-access-token:create` takes `--write-tool`, `--read-tool` and `--no-read-tools`.
* New `anzu:personal-access-token:list <userId>` and `anzu:personal-access-token:revoke <id>` commands, so an operator can find and revoke a token of any user.
* `PersonalAccessTokenVoter` denies every `auth_personalAccessToken_*` permission to a request authenticated by a personal access token, a super admin included, so a token limited to some tools cannot create a token with more tools, nor read or revoke other tokens.

### Changes
* The bundle no longer requires `doctrine/common`, which Doctrine marked abandoned; it never used it. `anzusystems/serializer-bundle` 7.1 dropped it as well. An application that uses `Doctrine\Common\Util\ClassUtils` and got `doctrine/common` only through these bundles must replace it.
* After a rollback to a version without `readTools`, a token with narrowed read tools sees every read tool its user may use until the new version is back.
* BC change: the authentication cache is gone, `PersonalAccessTokenAuthenticator` reads the token from the database on every request, so a revocation applies at once. `PersonalAccessTokenAuthCache`, `CachedPersonalAccessToken` and the `personal_access_token.auth_cache_pool` option are removed; remove the option and the pool from the host config.
* BC change: `PersonalAccessTokenFacade` requires `PersonalAccessTokenToolResolver` (autowired); code constructing it by hand has to change.
* BC change: the `personal_access_token.user_entity_class` option is gone. The user class comes from the common-bundle `settings.user_entity_class`; remove the option from the host config.
* BC change: `tokenHash` is unique through the mapped superclass, so a host removes its own `UniqueConstraint` on `tokenHash` and renames the index with a migration.
* BC change: `anzusystems/common-bundle` requirement raised to `^12.0` (`McpToolScope`, `getWriteToolNames()`, `getPermittedToolNames()`, `getToolCategory()` and `McpToolDefinition::$explicitGrant`).
* BC change: the bundle requires PHP 8.5, as `anzusystems/common-bundle` on this release line does.

## [5.2.1](https://github.com/anzusystems/auth-bundle/compare/5.2.0...5.2.1) (2026-09-16)

### Security
* Successful `POST login` and `POST refresh-token` requests are no longer written to the audit log. The OAuth2 `authorize` callback is excluded as well, although a GET is not audited under the default `logged_methods`.
* Requests rejected by `AuthenticationFailureHandler`, a failed `login` among them, are no longer written either. Failed `refresh-token` attempts are still logged.

## [5.2.0](https://github.com/anzusystems/auth-bundle/compare/5.1.0...5.2.0) (2026-09-10)

### Features
* The two 401 states of `PersonalAccessTokenAuthenticator` are told apart in the response body: `start()` (no `Authorization` header, or one that does not carry a personal access token) answers "Missing personal access token…", `onAuthenticationFailure()` (header present, token rejected) answers "The personal access token is invalid, revoked or expired…". Status code and `WWW-Authenticate` are unchanged. Callers could previously not tell a header that never reached the application from a bad token.
* `PersonalAccessTokenFacade::create()` rejects `neverExpires` combined with an `expiresAt` with a `ValidationException` on `expiresAt` instead of an `InvalidArgumentException`, so the console command reports it through its existing validation handling. Never-expiring tokens stay console-only — the management API cannot request one, so they can be issued only deliberately for a system user.
* `AbstractPersonalAccessToken::expiresAt` is nullable — `NULL` means the token never expires (active in `findOneActiveByTokenHash()`, skipped by `anzu:personal-access-token:notify-expiring`). Hosts must add a migration: `expires_at DATETIME DEFAULT NULL`, `user_id` foreign key `ON DELETE CASCADE`.
* `anzu:personal-access-token:create` gained `--never-expires` (mutually exclusive with `--expires-at`); `PersonalAccessTokenFacade::create()` gained `bool $neverExpires`. The management API keeps creating expiring tokens.
* `PersonalAccessTokenFacade::deleteByUser()` + `PersonalAccessTokenManager::delete()` remove all tokens of a user and invalidate their auth cache entries — call it before deleting the user (the only reliable path — `created_by`/`modified_by` of the user's own tokens still reference the user); the `user` join column additionally declares `onDelete: CASCADE` as a best-effort database-level cleanup (hosts must update the foreign key in their migration).
* `PersonalAccessTokenAuthCache` caches a `CachedPersonalAccessToken` (token id, user id) under a new key prefix instead of the bare user id.

### Changes
* BC change: `anzusystems/common-bundle` requirement raised to `^11.5`.
* BC change: `PersonalAccessTokenFacade` constructor gained `PersonalAccessTokenRepository $repository` (autowired).
* BC change: `AbstractPersonalAccessToken::getExpiresAt()` returns `?DateTimeImmutable`, `setExpiresAt()` accepts `null`; `PersonalAccessTokenAuthCache::getUserId()/storeUserId()` replaced by `getToken()/storeToken()`.
* A cached token whose user entity no longer exists now fails authentication instead of falling back to the database lookup.

## [5.1.0](https://github.com/anzusystems/auth-bundle/compare/5.0.0...5.1.0) (2026-08-05)

### Features
* New opt-in `personal_access_token` config section (disabled by default — upgrading without enabling it requires no schema or configuration changes): sha256-hashed bearer tokens bound to a user with expiration (default 2 months, max 1 year), revocation, a versioned auth cache with the entry lifetime capped at the token expiry, throttled `lastUsedAt` tracking and a read-only-mode guard.
* `AbstractPersonalAccessToken` mapped superclass — the host subclasses it, owns the table, indexes (`UNIQ_tokenHash`, `IDX_revokedAt_expiresAt`) and migration; the `user` relation targets the contracts `AnzuUser` via doctrine `resolve_target_entities`. Configured via `entity_class`, `user_entity_class` and `auth_cache_pool`.
* `PersonalAccessTokenAuthenticator` (`Security/Authentication`) — stateless bearer authenticator claiming only tokens with the `anzu_pat_` prefix, cache-first user lookup, uniform information-free 401 responses with a `WWW-Authenticate: Bearer` header.
* `PersonalAccessTokenVoter` + `PersonalAccessTokenPermission` — `auth_personalAccessToken_(create|read|revoke)` permissions with owner-only access and creation gated by `ROLE_MCP`.
* `PersonalAccessTokenController` (`Controller/Api`) — list own tokens, create (plaintext returned exactly once, request excluded from audit logs) and revoke; the host defines the routes.
* Console commands `anzu:personal-access-token:create` (prints the plaintext token once) and `anzu:personal-access-token:notify-expiring` (daily cron notifying owners 7 days and 1 day before expiry through `PersonalAccessTokenExpiryNotifierInterface`; no-op by default — alias your own implementation, which must be idempotent per (token, daysRemaining) pair because consecutive final-notice windows overlap).

### Changes
* BC change: `anzusystems/common-bundle` requirement floor raised to `^9.4` (uses `AuditLogResourceHelper::excludeFromAuditLogs()`), with `^12.0` allowed.
* BC change: new explicit `symfony/console` requirement `^7.3|^8.0` (invokable command support).
