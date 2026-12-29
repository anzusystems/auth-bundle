OAuth for MCP clients
=====================

Opt-in OAuth 2.1 authorization server for the MCP endpoint of the application (`mcp_oauth`). An MCP client that
publishes a client ID metadata document (CIMD) connects without a token: it finds the server through
`/.well-known/oauth-protected-resource` (RFC 9728) and `/.well-known/oauth-authorization-server` (RFC 8414), sends the
user to `/oauth/authorize`, and the user gives the consent on a page of the host admin. The client gets an access token
`anzu_mat_…` and a refresh token `anzu_mrt_…` with the tools of the consent. There is no client secret. A client without
CIMD connects through the optional registration of configured clients with a fixed `client_id` (`registration` in
[Configuration](#configuration)) or stays on [personal access tokens](personal_access_tokens.md).

Requirements:

* the `personal_access_token` section ([Personal access tokens](personal_access_tokens.md); the consent uses its tool resolver, constraint and tool scope);
* the common-bundle `mcp` section: `McpHostChecker` and its allowed hosts decide which host serves the routes;
* `symfony/twig-bundle` (error pages), `symfony/http-client` (client metadata documents) and `symfony/rate-limiter`
  (`rate_limiter`);
* Redis ≥ 6.2 and phpredis ≥ 6 (`GETDEL`, `SET … KEEPTTL`).

The server is the host of the MCP endpoint, so a client finds the resource and the issuer on one host. It is an own
implementation, not `league/oauth2-server`, which lacks the `resource` parameter, loopback redirect ports, client ID
metadata documents and the `iss` parameter. The tokens are opaque, not JWT. There is one scope, `mcp`: the lists
`readTools`, `explicitReadTools` and `writeTools` stored on the connection narrow its tools, with the same meaning as on
a [personal access token](personal_access_tokens.md).

## Entity

```php
use AnzuSystems\AuthBundle\Domain\McpOAuth\Repository\McpOAuthGrantRepository;
use AnzuSystems\AuthBundle\Entity\AbstractMcpOAuthGrant;
use Doctrine\ORM\Mapping as ORM;

#[ORM\Entity(repositoryClass: McpOAuthGrantRepository::class)]
#[ORM\Table(name: 'mcp_oauth_grant')]
#[ORM\Index(name: 'IDX_user_revokedAt', fields: ['user', 'revokedAt'])]
#[ORM\Index(name: 'IDX_revokedAt_expiresAt', fields: ['revokedAt', 'expiresAt'])]
class McpOAuthGrant extends AbstractMcpOAuthGrant
{
}
```

The table name is explicit: the `underscore_number_aware` naming strategy would make it `mcp_o_auth_grant`. Generate
the migration with `doctrine:migrations:diff`. The `user` foreign key has no `ON DELETE` rule (see [Deleting a user](#deleting-a-user)).
The nullable `redirectUriLoopback` column tells whether the redirect URI of the connection is a loopback address, so
the client runs on the computer of the user; connections created before it was added have null.

## Configuration

```yaml
anzu_systems_auth:
  mcp_oauth:
    enabled: true
    entity_class: App\Entity\McpOAuthGrant
    # Public URL of the host that serves MCP; it is the issuer.
    issuer: https://mcp.example.com
    # Route of the MCP endpoint; the resource is the issuer and the path of this route.
    resource_route: _mcp_endpoint_example
    # Name of the resource shown by MCP clients.
    resource_name: Example
    # Consent page of the admin; {requestId} is replaced with the id of the request.
    consent_url: https://admin.example.com/mcp-oauth/authorize/{requestId}
    # Redis connection of the host for requests, codes and access tokens.
    redis_service_id: AppRedis
    # Rate limiter factory of the host, one limit per client IP (see Rate limit below).
    rate_limiter: limiter.mcp_oauth
    access_token_lifetime: 3600       # seconds
    refresh_token_lifetime: 2592000   # seconds after the last refresh
    grant_lifetime: 7776000           # seconds after the consent, then the user connects again
    client_metadata:
      # Exact hosts of client ID metadata documents, without subdomains: a list, or an env placeholder
      # such as '%env(csv:MCP_OAUTH_ALLOWED_CLIENT_HOSTS)%', checked for at least one host and only
      # host names when the service is built.
      allowed_hosts:
        - client.example.com
      cache_pool: cache.app           # caches a valid document for 1 hour, a refused one for 1 minute
      http_client: http_client        # the bundle sets redirects, timeout and headers on every request
    registration:
      enabled: false
      clients:
        # The client_id the registration answers for this client; no ":" or "/", at most 255 characters.
        - client_id: example-app
          # The name shown on the consent page, at most 255 characters.
          client_name: Example App
          # https, "/" right after the host and a path of letters, digits and "._~/-".
          redirect_uri_prefix: https://redirect.example.com/r/app-
          rotate_refresh_token: true    # false keeps the refresh token on refresh
```

`registration.enabled` needs at least one client. The `client_id` of every client is unique, and no
`redirect_uri_prefix` starts with another one, so a redirect URI belongs to at most one client; the container build
fails otherwise.

`POST /oauth/register` (RFC 7591) accepts a JSON document of at most 5 KiB whose `redirect_uris` contain the
`redirect_uri_prefix` of a client followed by one path segment of 1 to 128 letters, digits, `_` and `-`. It
answers 201 with the `client_id` and `client_name` of that client, only the redirect URIs of that client and
`token_endpoint_auth_method: none`, `400 invalid_redirect_uri` (for redirect URIs of no client or of two clients) or
`400 invalid_client_metadata`, and stores nothing: `/oauth/authorize` checks the redirect URI of a configured
`client_id` against the prefix of that client again and fetches no client metadata document. The metadata of the authorization server name `registration_endpoint` only
when the registration is enabled.

A connection whose client ID is a client with `rotate_refresh_token: false` does not rotate its refresh token, also with
the registration disabled, so keep the client in `clients` while it has connections: removed, its connections would
rotate, and a client that refuses a rotated refresh token would lose them. A refresh returns the same refresh token and
a new access token, extends the refresh token by `refresh_token_lifetime` up to the end of the connection, and answers
`503 temporarily_unavailable` when another refresh of the connection won at the same moment. Its tokens have the new
format also with `token_format: old`.

The authorization code lives 60 seconds and a pending request 10 minutes. A client metadata document must be served
over `https` on port 443 from an allowed host, without redirects, within 5 seconds, as at most 5 KiB of JSON. Its
`client_id` must be its own URL, `redirect_uris` must be a non-empty list of strings, `token_endpoint_auth_method` must
be missing or `none`, and `grant_types`, if present, must be a list of strings with `authorization_code`. The requested `redirect_uri` must
be one of `redirect_uris` and use `https`, or `http` on a loopback host, where its port may differ.

## Rate limit

`/oauth/authorize`, `/oauth/authorize/complete`, `/oauth/token`, `/oauth/register` and `/api/mcp/leaked-tokens` take one
token per request from the limiter of `rate_limiter`, keyed by the client IP (`Request::getClientIp()`, so behind a
proxy configure the trusted proxies). The option is required and takes the id of any `RateLimiterFactoryInterface` service, usually one from the framework
config (it requires `symfony/rate-limiter`):

```yaml
framework:
  rate_limiter:
    mcp_oauth:
      policy: sliding_window
      limit: 300
      interval: '1 minute'
```

The token requests of a web client come from the servers of its vendor, so many users share one IP there; set the
limit with that in mind. Over the limit a page answers 429 with the error page (`tooManyRequests`) and `/oauth/token`
answers 429 with `{"error": "temporarily_unavailable"}`, both with `Retry-After` in seconds. The metadata routes are not
limited. An IPv6 client is keyed by its /64 network, an IPv4 client by its address. When the lock of the limiter cannot be
acquired (its Redis is down), the request goes on without a limit and a warning is logged, so the flow answers its own
503 instead of a 500.

## Security

```yaml
security:
  firewalls:
    mcp_oauth:
      pattern: ['^/oauth/', '^/\.well-known/oauth-']
      security: false
      stateless: true
    mcp_leaked_tokens:
      pattern: ^/api/mcp/leaked-tokens
      security: false
      stateless: true
    mcp:
      pattern: ^/api/mcp
      stateless: true
      provider: app_user_provider_id
      entry_point: AnzuSystems\AuthBundle\Security\Authentication\McpOAuthAccessTokenAuthenticator
      custom_authenticators:
        - AnzuSystems\AuthBundle\Security\Authentication\McpOAuthAccessTokenAuthenticator
        - AnzuSystems\AuthBundle\Security\Authentication\PersonalAccessTokenAuthenticator
  access_control:
    - { path: ^/oauth/, roles: PUBLIC_ACCESS }
    - { path: ^/\.well-known/oauth-, roles: PUBLIC_ACCESS }
    - { path: ^/api/mcp/leaked-tokens, roles: PUBLIC_ACCESS }
    - { path: ^/api/mcp, roles: IS_AUTHENTICATED_FULLY }
```

The leaked token firewall goes before the MCP firewall, and its `access_control` rule before the rule of `^/api/mcp`.

The entry point answers 401 with `WWW-Authenticate: Bearer resource_metadata="…", scope="mcp"`, which starts the OAuth
flow in the client; a rejected `anzu_mat_` token adds `error="invalid_token"`. A personal access token keeps its own
401 without `resource_metadata`. When Redis is down an access token of the old format with `token_format: old` gets 503
with `Retry-After: 30`, so the clients do not all refresh at once (common-bundle 12.3 or later keeps the header in the
JSON error response); an access token of the new format needs no Redis. The admin controllers belong behind the admin firewall (JWT or session), not behind a firewall that accepts
tokens.

## Routes

```php
$routes->import(resource: McpOAuthServerController::class, type: 'attribute');
$routes->import(resource: McpOAuthAuthorizationRequestController::class, type: 'attribute')->prefix('/api/adm/v1');
$routes->import(resource: McpOAuthGrantController::class, type: 'attribute')->prefix('/api/adm/v1');
$routes->import(resource: PersonalAccessTokenController::class, type: 'attribute')->prefix('/api/adm/v1');
$routes->import(resource: McpLeakedTokenController::class, type: 'attribute');
```

`McpOAuthServerController` is imported without a prefix: the well-known paths must be at the root of the host. Its
routes carry `McpHostRouteListener::ALLOWED_ON_MCP_HOST` and answer 404 on any other host than the MCP one.
`/oauth/register` answers 404 when the registration is disabled. `McpLeakedTokenController` is imported without a
prefix and its routes answer on every host, the MCP one included. `PersonalAccessTokenController` serves the admin:
`GET personal-access-token/user/{userId}` lists the active personal access tokens of a user (latest use first) and
`PATCH personal-access-token/{id}/revoke` revokes one. Both see only the tokens of the `mcp` channel; a token of another
channel answers 404.

## Leaked tokens

Anyone who finds a token can report it, and the bundle revokes its connection. A report revokes only a current token:
a personal access token, or the refresh token or latest access token of a connection, in either format, that is not
revoked, not expired and verifies with its secret. The latest access token still counts after it expired, while its
connection is active. With `token_format: old`, every access token of the old format counts until it expires, also one
issued before the last refresh; with `token_format: new` none does.
A previous refresh token, an unknown or foreign token and a token of a revoked connection change nothing, and the
answer is the same, so a report tells nothing about a token. A revoked connection is recorded as `leakRevoked` (see [Logs and monitoring](#logs-and-monitoring)) and, with `api_alert` enabled, goes with the leak to the
[alert engine](api_alerts.md).

`POST /api/mcp/leaked-tokens` takes a JSON object of at most `McpLeakedTokenReport::PUBLIC_CONTENT_MAX_BYTES`
(8 192) bytes:

```json
{"token": "anzu_pat_<selector>_<secret>", "source": "example-paste", "url": "https://paste.example.com/1"}
```

`token` is a string of at most 512 characters; white space around it is ignored, and a token of white space only is
refused. `source` (cut to 64 characters) and `url` (cut to 2 048 characters, kept only with the `http` or `https`
scheme) are optional, and one that contains a token of this bundle (`anzu_pat_`, `anzu_mat_` or `anzu_mrt_`), not only
the reported one, is dropped. The answer is 202 `{}` for every well-formed body, 400 `{"error":"invalid_request"}` for
another body, and 429 with `Retry-After` over the limit of `mcp_oauth.rate_limiter`.

`POST /api/mcp/leaked-tokens/github` takes the reports of the GitHub Secret Scanning Partner Program: a JSON list of
`{"token", "type", "url", "source"}` items of at most `McpLeakedTokenReport::GITHUB_CONTENT_MAX_BYTES` (1 MiB),
signed in the `Github-Public-Key-Identifier` and `Github-Public-Key-Signature` headers. The bundle verifies the ECDSA
signature with the public keys of GitHub and answers 200 `[]`, 401 `{}` for a missing or wrong signature, 400
`{"error":"invalid_request"}` for a body that is over the size limit or not a list, and 503 `{}` when the keys cannot
be downloaded. The keys are cached for 24 hours. A key identifier that is not in the cache downloads them again at most
once in 5 minutes, and the attempt is stored before the download, so concurrent requests do not download them as well.

```yaml
anzu_systems_auth:
  mcp_oauth:
    leaked_token:
      github:
        http_client: http_client  # default
        cache_pool: cache.app     # default
```

The cache pool must be shared by all instances of the application, for example Redis: with a pool per instance every
instance downloads the keys and together they use up the limit of GitHub. Joining the partner program, with the token
pattern and the URL of the route, is up to the host application.

## Consent page

`/oauth/authorize` stores the request, sets the host-only cookie `__Host-anzu_mcp_oauth` and redirects to
`consent_url`. The consent page of the admin:

1. loads `GET <prefix>/mcp-oauth-authorization-request/{requestId}` (client name and host, host of the redirect,
   whether the client runs on this computer, expiry);
2. offers the tools from `GET <prefix>/mcp-oauth-grant/tools`;
3. sends `POST <prefix>/mcp-oauth-authorization-request/{requestId}/approve` with `readTools`, `explicitReadTools` and
   `writeTools`, or `POST …/deny`;
4. moves the whole window to the `redirectUrl` of the answer (`/oauth/authorize/complete`). The code is issued only
   there, when the cookie and the one-time `approval` secret both match, so a consent link opened in another browser
   or an approve sent by another site gives nobody a token.

Hide the buttons when the page runs in a frame. The login of the admin must bring the user back to the consent page.
Approve and deny answer 404 for an unknown or expired request and 409 for a decided one.

## Error pages

The HTML error pages of `/oauth/authorize` and `/oauth/authorize/complete` come from
`@AnzuSystemsAuth/McpOAuth/error.html.twig` in English. Override it in
`templates/bundles/AnzuSystemsAuthBundle/McpOAuth/error.html.twig` to translate it. The template gets one variable,
`pageError`, a value of `McpOAuthPageError` (`unsupportedClient`, `requestExpired`, `browserMismatch`, `unavailable`,
`tooManyRequests`).

## Deleting a user

Call `McpOAuthGrantFacade::deleteByUser($user)` next to `PersonalAccessTokenFacade::deleteByUser($user)`, in the same
transaction as the delete of the user: the `user` foreign key has no `ON DELETE` rule.

## Logs and monitoring

`/oauth/token`, `/oauth/register`, `/api/mcp/leaked-tokens`, approve and deny are excluded from the audit log, which
stores response bodies. `/oauth/token` and both leaked token routes also keep their request body out of the
application log (`excludeContentFromLogs`). An unexpected error of `/oauth/token` or `/oauth/register` is logged without
the request body and answers `500 server_error`. A host that sends request bodies to an external error monitor removes
them for `/oauth/` and `/api/mcp/leaked-tokens`; with Sentry, add both prefixes to the request filter of `before_send`
and `before_send_transaction`. A new connection is logged at info level with the user, the
client, the connection id and the tools, and so is a change of its tools, with the previous and the new tools. A
connection revoked after a reused refresh token is logged at warning level.
A refresh refused because another refresh of the same connection rotated the token at the same moment, and a rotated
refresh token used again within the 60 second grace, are logged at info level. A rotated refresh token used again within
the grace revokes the connection when the connection verified an access token or rotated again since that rotation
and `token_format` is `new`.

A refused personal access token, access token or refresh token is logged at info level as `MCP token refused.` with
`reason` (`malformedToken`, `unknownToken`, `invalidSecret`, `legacyTokenRejected`, `revoked`, `expired`,
`userDisabled`, `clientMismatch`, `resourceMismatch`, `channelMismatch`, `ipNotAllowed`), `tokenKind`, `credentialType`, `credentialId`, `userId` and
`clientId`. A registration is logged at info level with
`redirect_uris`, `grant_types`, `response_types`, `token_endpoint_auth_method` and `client_name` of the document, a
refused one also with `error`; strings are cut to 512 characters, lists to 10 items, and another type is logged by its
type name. Every refresh of a connection that does not rotate its refresh token is logged at info level with the client
IP, and also at warning level when the previous access token had more than half of its lifetime left. No log holds a
token. The classes that write these logs are `PersonalAccessTokenAuthenticator`,
`McpOAuthAccessTokenAuthenticator`, `McpOAuthTokenFacade`, `McpOAuthGrantFacade` and
`McpOAuthClientRegistrationFacade`; a host can send their logs to its own channel.

The bundle also writes records to the API log of common-bundle (`ApiLogCollector`):

* `authFailure` for a refused token, written by `onAuthenticationFailure()` of the authenticator, or by
  `McpOAuthTokenFacade` for a refresh token, with
  `failureReason`, `tokenKind`, and the connection and user when the token belongs to a known connection. The entry
  point of `McpOAuthAccessTokenAuthenticator` records a request without a bearer token (`missingToken`) and with a
  bearer token of no accepted kind (`malformedToken`), and so does the entry point of a
  `PersonalAccessTokenAuthenticator` of another channel than `mcp`, which also logs them at info level. The record has the
  channel of the token when the token is known, otherwise the channel of the authenticator, and in `params` the route
  parameters named in `$loggedRouteParams`.
* `connection` when a connection is created (`created`) or revoked (`revoked` with `byUserId`, `reuseRevoked`,
  `leakRevoked` with `origin`, `source`, `url` and `tokenKind`, `autoRevoked` with `rule` and `alertId`). An already
  revoked connection records nothing. The API log cuts the texts in `params` to `ApiLog::PARAMS_TEXT_MAX_LENGTH`
  characters.

The info log and the record of a refused token pass `ApiLogRecordLimiter` of common-bundle, which takes one token
from the limiter of `anzu_systems_common.api_log.rejected_request_rate_limiter` per record:

```yaml
anzu_systems_common:
  api_log:
    rejected_request_rate_limiter: limiter.api_log_rejected
```

`McpTokenFailureLogChecker` chooses the key. Every key holds the client network: the address of an IPv4 client, the /64
network of an IPv6 client, and one shared value for all requests without a client IP. A refusal of a known connection is
keyed by the connection (`McpConnection::getKey()`) and the network, unless its reason is `revoked` or `expired`; an
expired access token of an active connection has the reason `expired` too. A request without a token (`missingToken`) is
keyed by the network and the reason, so it does not use up the limit of the refused tokens. The other refusals are keyed
by the network alone. Without the option every refusal is written, and so is a refusal when the lock of the limiter cannot be
acquired. A refused refresh token on `/oauth/token` is always logged at info level; only its record is limited.

## Proxy and firewall rules

The paths `/.well-known/oauth-*`, `/oauth/token`, `/oauth/register` and the MCP endpoint without an `Authorization`
header or with `Bearer anzu_mat_…`, in both formats (`anzu_mat_{selector}_{secret}` and `anzu_mat_` with 64 hex
characters), must reach the application, and so must `/api/mcp/leaked-tokens` and
`/api/mcp/leaked-tokens/github`. A leaked token travels only in the request body, never in an `Authorization` header.
`/oauth/authorize*` is opened in the browser of the user. The cookie prefix `__Host-` needs a secure context, so a local host must be `https` or `*.localhost`.

## Permissions

`AnzuSystems\AuthBundle\Security\McpPermission`, voted by `McpVoter`:

* `auth_mcp_connect`: read a consent request, list the tools to grant, approve, and change the tools of an own
  active connection (`PATCH mcp-oauth-grant/{id}/tools`, a revoked or expired one answers 404);
* `auth_mcp_connectWithWriteTools`: write tools in the list, in the consent and in a change of the tools, and in every
  request of a connection;
* `auth_mcp_manageConnections`: list the connections and the personal access tokens of another user
  (`GET mcp-oauth-grant/user/{userId}`, `GET personal-access-token/user/{userId}`) and revoke them.

"Owner only" counts as allowed: the permissions have no subject. A request authenticated by a personal access token or
an OAuth access token gets none of them, a super admin included. Deny needs no permission beyond the host firewall.
Listing and revoking own connections and revoking an own personal access token need none either; without
`auth_mcp_manageConnections` a connection or personal access token of another user answers 404. Only the owner changes the tools of a connection, because more tools need a consent: a
connection of another user answers 404 also with `auth_mcp_manageConnections`. The change applies from the next request, as
for a personal access token. A host may use `auth_mcp_connect` as its rule for who may use MCP at all, but on an MCP
request it must check it for the user (`UserAuthorizationCheckerInterface::isGrantedForUser()` or the user's resolved
permissions), not with `isGranted()` or `access_control`, which deny it to every token. Declare the permissions in the
host's common-bundle permission config with their translations:

```yaml
anzu_systems_common:
  permissions:
    config:
      auth_mcp:
        connect:
        connectWithWriteTools:
        manageConnections:
    translation:
      subjects:
        auth_mcp:
          en: AI apps over MCP
      actions:
        connect:
          en: Connect
        connectWithWriteTools:
          en: Connect with write tools
        manageConnections:
          en: Manage connections of other users
```

A connection keeps its write tools only while its user holds `auth_mcp_connectWithWriteTools` (or is a super admin):
the access token authenticator checks it on every request. Every refresh sets `lastUsedAt` of a connection; a request
updates it at most once in 5 minutes, except the first request after each rotation, which is written at once, and
never raises its locking version. A connection ends 90 days after the consent by default, or 30 days after its last
refresh. A refresh token used again more than 60 seconds after its rotation revokes the connection. Only the latest
access token of the new format of a connection is valid; with `token_format: old` the previous access token stays valid
until it expires. A connection of a registered client with `rotate_refresh_token: false` keeps its refresh token on
refresh.

## Notifications

`McpOAuthGrantNotifierInterface` (no-op by default, alias your own implementation) is called with a new connection
right after it is stored, so `notifyCreated()` must not throw. The daily `anzu:mcp-oauth:notify-expiring` command calls
`notifyExpiring()` for connections that end in 7 days or in 1 day; a connection whose refresh token ends sooner is
skipped, it ends unused before that. The final-notice windows of consecutive runs overlap, so the implementation must
be idempotent per (connection, daysRemaining) pair.

With `api_alert` enabled, every stored revocation of a personal access token or a connection goes to the alert engine
(`ApiAlertRevocationFacade::process()`). Its `McpConnectionRevocation` holds the connection and the
`McpConnectionRevocationCause`: the operation (`revoked`, `reuseRevoked`, `leakRevoked`, `autoRevoked`), the id of the
user who revoked it and the leak. A
connection that was already revoked is not passed on. The engine logs its own errors, so the revocation stays stored
and its caller gets no exception.

`PersonalAccessTokenFacade::revoke($token, $cause)` and `McpOAuthGrantFacade::revoke($grant, $cause)` revoke with a
`McpConnectionRevocationCause`, which sets the operation and the parameters of the API log record:
`createByUser(?AnzuUser $byUser = null)` (`revoked` with `byUserId`), `createReuse()` (`reuseRevoked`),
`createLeak(McpTokenLeak $leak)` (`leakRevoked` with the leak) and `createAuto(string $rule, int $alertId)`
(`autoRevoked` with `rule` and `alertId`). An already revoked token or connection is left as it is.
