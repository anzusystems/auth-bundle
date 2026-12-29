AnzuSystems Auth Bundle by Petit Press a.s. (www.sme.sk)
=====

Provides authentication, MCP credentials (OAuth, personal access tokens) and API alerts among Anzusystems' projects.

---

## Installation

From within container execute the following command to download the latest version of the bundle:
```console
$ composer require anzusystems/auth-bundle --no-scripts
```

### Step 3: Use the Bundle

Configure the `AnzuAuthBundle` in `config/anzu_systems_auth.yaml`:

```yaml
anzu_systems_auth:
  cookie:
    domain: .anzusystems.localhost
    secure: false # use true for PROD environment!
  jwt:
    audience: anz
    algorithm: ES256 # enum (ES256|RS256), default "ES256"
    public_cert: '%env(base64:AUTH_JWT_PUBLIC_CERT)%' # string representation of a public certificate
    private_cert: '%env(base64:AUTH_JWT_PRIVATE_CERT)%' # string representation of a private certificate
  authorization:
    enabled: true
    refresh_token:
      storage:
        redis:
          service_id: SharedTokenStorageRedis # service id of \Redis instance
    auth_redirect_default_url: http://admin-dam.anzusystems.localhost
    auth_redirect_query_url_allowed_pattern: '^https?://(.*)\.anzusystems\.localhost(:\d{2,5})$'
    type: json_credentials
```

Configure the [SecurityBundle](https://symfony.com/doc/current/reference/configuration/security.html) in `config/security.yaml`:

```yaml
security:
  providers:
    app_user_provider_email:
      entity:
        class: App\Entity\User
        property: email

  auth:
    pattern: ^/api/auth/
    stateless: true
    provider: app_user_provider_email
    json_login:
      check_path: auth_login
      success_handler: AnzuSystems\AuthBundle\Security\AuthenticationSuccessHandler
      failure_handler: AnzuSystems\AuthBundle\Security\AuthenticationFailureHandler
    logout:
      path: auth_logout

  access_control:
    - { path: ^/api/auth/, roles: PUBLIC_ACCESS }
```

Configure routing:
```php
$routes
    ->import('@AnzuSystemsAuthBundle/Controller/Api/JsonCredentialsAuthController.php', type: 'attribute')
    ->prefix('/api/auth/');
```

With `type: oauth2`, `OAuth2HttpClient` also works with the users of the provider as the service of the application:

```yaml
anzu_systems_auth:
  authorization:
    type: oauth2
    oauth2:
      user_info_by_email_url: 'https://sso.example.com/user/{email}'
      user_create_url: 'https://sso.example.com/user'
```

`getSsoUserInfoByEmail()` finds a user and throws `SsoUserNotFoundException` when the provider answers 404.
`createSsoUser()` sends `POST` with the JSON body `{"email": "…"}` to `user_create_url` and reads the created user from the
answer. Any other failure of either method, an empty `user_create_url` included, is an
`UnsuccessfulUserInfoRequestException`, the parent of `SsoUserNotFoundException`, or an
`UnsuccessfulAccessTokenRequestException` when the provider gives no service token.

## Personal access tokens

Opt-in personal access token (PAT) authentication: a bearer token bound to a user and stored as an HMAC with a server
key, with optional expiration, revocation and expiry notifications. A token has the format
`anzu_pat_{selector}_{secret}`, a selector of 16 and a secret of 64 lower-case hex characters. A token of the old format
(`anzu_pat_` and a SHA-256 hash in the database) is still accepted until a later release removes it. Disabled by default — a project that does not enable it needs no schema or
configuration changes after a bundle upgrade.

Tokens are issued and changed with the `anzu:personal-access-token:*` commands, or by the host through
`PersonalAccessTokenFacade`; with `mcp_oauth` enabled, `PersonalAccessTokenController` (*Routes* below) lists and revokes
the ones of the `mcp` channel as well. They are meant for systems and
clients without OAuth; people connect MCP clients through the `mcp_oauth` section (*OAuth for MCP clients* below).

Enable it by subclassing the mapped superclass and pointing the config to it:

```php
use AnzuSystems\AuthBundle\Domain\PersonalAccessToken\Repository\PersonalAccessTokenRepository;
use AnzuSystems\AuthBundle\Entity\AbstractPersonalAccessToken;
use Doctrine\ORM\Mapping as ORM;

#[ORM\Entity(repositoryClass: PersonalAccessTokenRepository::class)]
#[ORM\Table(name: 'personal_access_token')]
#[ORM\Index(name: 'IDX_revokedAt_expiresAt', fields: ['revokedAt', 'expiresAt'])]
class PersonalAccessToken extends AbstractPersonalAccessToken
{
}
```

```yaml
anzu_systems_auth:
  personal_access_token:
    enabled: true
    entity_class: App\Domain\PersonalAccessToken\Entity\PersonalAccessToken
    token_hash_key: '%env(AUTH_TOKEN_HASH_KEY)%'
    token_format: '%env(AUTH_TOKEN_FORMAT)%'   # old or new, new by default
```

`token_hash_key` is required: a secret of at least 64 characters (`openssl rand -hex 32`), the same for every process of
the host. It hashes personal access tokens, MCP access and refresh tokens, and signs authorization codes, authorization
requests and cached client metadata documents. It is checked when a token is first created or verified, not when the
container is built, so an env placeholder works. Change it only when it leaks: a new value invalidates every token of
the new format, every MCP connection (each client connects again with a consent) and every authorization flow in
progress. List the personal access tokens to issue again with
`SELECT id, user_id, name, expires_at FROM personal_access_token WHERE selector IS NOT NULL AND revoked_at IS NULL;`,
revoke each with `anzu:personal-access-token:revoke` and create it again.

`token_format: old` issues tokens as 7.x did (SHA-256, MCP access tokens in Redis, personal access tokens without a
selector) and reads both formats. `new` issues the new format, keeps the MCP access token on its connection in the
database and refuses an MCP access token of the old format with 401; the client refreshes it. Deploy with `old`, switch
to `new` when every process of the host runs this version, and do not go back to an earlier version after the switch:
it refuses every token of the new format. Going back to `old` keeps every token working, but MCP access tokens are
read from Redis again, so a write to Redis gives access to any connection.

The migration adds the nullable `selector` with a unique index to the personal access token table, and `selector`,
`access_token_hash` and `access_token_expires_at` to the MCP connection table. Give every existing connection a random
selector of 16 lower-case hex characters, in MySQL `LOWER(HEX(RANDOM_BYTES(8)))`. The personal access token table also has
`channel` (not null, `mcp` by default), `allowed_ips` (nullable JSON) and `replaced_at` (nullable), see *Channels and IP
addresses* and *Regeneration* below.

The `user` relation targets `AnzuSystems\Contracts\Entity\AnzuUser` — make sure doctrine
`resolve_target_entities` maps it to the project user class. Add the doctrine mapping for the bundle's `Entity`
namespace and generate the migration with `doctrine:migrations:diff`. The user class comes from the common-bundle
`settings.user_entity_class`. The entity relies on constructor-less proxies, so use doctrine/orm 3 (lazy ghosts);
the ORM 2 legacy proxy strategy conflicts with the final entity constructor.

Wire the authenticator into a firewall protecting the API that accepts the tokens:

```yaml
security:
  firewalls:
    mcp:
      pattern: ^/api/mcp
      stateless: true
      provider: app_user_provider_id
      entry_point: AnzuSystems\AuthBundle\Security\Authentication\PersonalAccessTokenAuthenticator
      custom_authenticators:
        - AnzuSystems\AuthBundle\Security\Authentication\PersonalAccessTokenAuthenticator
```

Every token says which MCP tools it may use, set at creation and replaceable later, in three separate lists:

* `writeTools` (`AbstractPersonalAccessToken::getWriteTools()`): the write tools, stored in the nullable JSON column
  `write_tools`. An empty list is a read-only token, and so is `NULL` in the column.
* `readTools` (`getReadTools()`): the read tools, stored in the nullable JSON column `read_tools`. `null` keeps every
  read tool the user may use, also ones added later, and `[]` gives none. A tool declared with
  `#[AsMcpTool(explicitGrant: true)]` is never a part of this list, `null` included.
* `explicitReadTools` (`getExplicitReadTools()`): the read tools declared with `#[AsMcpTool(explicitGrant: true)]`,
  each by name, stored in the nullable JSON column `explicit_read_tools`. An empty list gives none, and so does `NULL`
  in the column. The list does not depend on `readTools`, so a token can keep every read tool and one of these.

A token never gets more than its user: the tool permission is checked again on every call. An MCP preview tool
(`#[AsMcpTool(previewOf: …)]`) is never listed: a token gets it together with its write tool.

Every name must be a tool of the right kind in the common-bundle MCP configuration and may be listed once, otherwise
creation and a change of the tools fail validation on that field: an `explicitGrant` tool in `readTools` fails, and so
does another read tool in `explicitReadTools`. In an application without MCP enabled every name fails. The `anzu:personal-access-token:create` command relies on this check only and does not look at the user's
permissions.

`anzu:personal-access-token:update-tools` (`PersonalAccessTokenFacade::updateTools()`) replaces the three lists at
once; the name, the expiration and the token value stay. It refuses a revoked or expired token, and every name must be
a tool whose mapped permission the owner of the token holds. A change of the tools applies from the next request. The
MCP server does not announce it, so a connected client sees an added tool only after it reconnects; a removed tool is
refused at once.

The authenticator puts a common-bundle `McpToolScope` on the security token
(`PersonalAccessTokenAuthenticator::TOOL_SCOPE_ATTRIBUTE`, with `explicitReadTools` as its `explicitToolNames`), and
`PersonalAccessTokenToolScopeProvider` is registered as common-bundle's `McpToolScopeProviderInterface`, so the MCP
server hides and refuses the other tools. A JWT or session has no scope, so it gets no write tool, a super admin
included.

Both authenticators also put a common-bundle `McpConnection` on the security token
(`PersonalAccessTokenAuthenticator::MCP_CONNECTION_ATTRIBUTE`): the id and the name of the personal access token, or the
id of the OAuth connection with the client ID and the client name of its consent. `McpConnectionProvider` is registered
as common-bundle's `McpConnectionProviderInterface`, so the MCP tool call log names the connection, and a host can store
it with the data a write tool changes. `AbstractPersonalAccessToken::getMcpConnection()` and
`AbstractMcpOAuthGrant::getMcpConnection()` build the value. A JWT or session has no connection, so the provider returns
`null`.

Deleting a user: call `PersonalAccessTokenFacade::deleteByUser($user)` before removing the user entity — it deletes the
user's tokens in one flush. The `user` join column also declares `onDelete: CASCADE`,
but that is best-effort only: the `created_by`/`modified_by` columns of the user's own tokens still reference the user, so
the explicit `deleteByUser()` call is the contract.

Console commands:

* `anzu:personal-access-token:create <userId> --name=<label> [--expires-at=...] [--never-expires] [--write-tool=<name> ...] [--read-tool=<name> ... | --no-read-tools] [--explicit-read-tool=<name> ...]` —
  prints the plaintext token once. `--never-expires` creates a token with `expiresAt = NULL` (skipped by the expiry
  notifications, mutually exclusive with `--expires-at`), for a system user (e.g. a service integration). `--write-tool`
  is repeatable, one write tool per option; without it the token is read only. `--read-tool` is repeatable too; without
  it the token keeps every read tool its user may use except the `explicitGrant` ones, and `--no-read-tools` gives it
  none. `--explicit-read-tool` is repeatable and grants one `explicitGrant` read tool per option, whatever the other
  read tool options say. The command prints the granted tools.
* `anzu:personal-access-token:list <userId>` — lists a user's tokens with id, status, dates and tools, never the token
  itself.
* `anzu:personal-access-token:revoke <id>` — revokes a token of any user, it stops working at once. A token already
  revoked stays as it is.
* `anzu:personal-access-token:update-tools <id> [--write-tool=<name> ...] [--read-tool=<name> ... | --no-read-tools | --all-read-tools] [--explicit-read-tool=<name> ...]` —
  replaces the three tool lists of a token of any user. With any tool option it needs exactly one of `--read-tool`,
  `--no-read-tools` and `--all-read-tools`, otherwise it saves nothing and fails: the new lists replace the old ones,
  so an operator who adds a write tool must also say which read tools stay. `--all-read-tools` sets `readTools` to
  `null`, so it is the only option needed for a token with every read tool and nothing else. Without
  `--explicit-read-tool` the token loses its `explicitGrant` tools, without `--write-tool` it becomes read only. Unlike `create` it checks the permissions of the owner of the token, and it refuses a revoked or expired
  token. It prints the previous and the new tools. Run in a terminal without any of these options, it shows the token,
  offers the tools the owner may grant and asks for the read tools (`all`, `selected` or `none`), the explicit read
  tools and the write tools, with the current choice as the default answer. A list is answered with numbers or names
  separated by a comma, `none` for an empty one. A tool the token holds and the owner may no longer grant is listed and
  removed when saved. The command shows the change and saves it after a confirmation. Run without any
  of these options where it cannot ask (`--no-interaction`, or no terminal, such as a cron job), it saves nothing and
  fails with a message that names the options; with `--quiet` it fails without the message. Answers piped to it are
  read like answers typed in a terminal.
* `anzu:personal-access-token:notify-expiring` — daily cron; notifies owners of tokens expiring in 7 days or 1 day, of
  the `ext` channel also in 30 days, and skips replaced tokens. It notifies through
  `PersonalAccessTokenExpiryNotifierInterface` (no-op by default — alias your own implementation). The final-notice
  windows of consecutive runs overlap, so the implementation must be idempotent per (token, daysRemaining) pair — e.g.
  dispatch under an event name containing both.

### Channels and IP addresses

A token belongs to one API log channel (`ApiLogChannel` of common-bundle), `mcp` by default, set at creation:
`PersonalAccessTokenFacade::create(channel: ApiLogChannel::Ext, …)`. `PersonalAccessTokenAuthenticator` accepts only the
tokens of its own channel; the one the bundle registers accepts `mcp`. For another API register a second service of the
same class and use it as the entry point and the authenticator of its firewall:

```php
$services->set('app.ext_token_authenticator', PersonalAccessTokenAuthenticator::class)
    ->autowire()
    ->arg('$channel', ApiLogChannel::Ext)
    ->arg('$loggedRouteParams', ['identifier'])
;
```

```yaml
security:
  firewalls:
    ext:
      pattern: ^/api/ext/
      stateless: true
      provider: app_user_provider_id
      entry_point: app.ext_token_authenticator
      custom_authenticators:
        - app.ext_token_authenticator
  access_control:
    - { path: ^/api/ext/, roles: IS_AUTHENTICATED_FULLY }
```

The `access_control` rule is required: the authenticator does not refuse a request without a personal access token by itself,
only the entry point does, and without the rule such a request reaches the controller.

`$loggedRouteParams` names the route parameters saved with a refusal in the API log, each cut to 255 characters. A token
outside the `mcp` channel always has a selector, also with `token_format: old`. `anzu:personal-access-token:create`
creates only `mcp` tokens; the other commands work with the tokens of every channel.

`allowedIps` limits a token to at most `AbstractPersonalAccessToken::ALLOWED_IPS_MAX` (20) IPv4 or IPv6 addresses and CIDR
ranges; an empty list allows every address. An invalid or empty item fails the validation on its index, such as
`allowedIps[1]`. The address comes from `Request::getClientIp()`, so configure the trusted proxies of the host. A kernel that
extends `AnzuKernel` of common-bundle also trusts the address in the request header `X-LoadBalancer-IP`: when a client can
reach the application without the proxy that overwrites this header, remove the header in `handle()` of the kernel before
the parent call, otherwise the client can forge its address.

A token of another channel is refused with the reason `channelMismatch` and another address with `ipNotAllowed`, both
only after the secret is verified. The answer is the same 401 as for every other refused token.

With `maxActive`, `create()` throws `PersonalAccessTokenRefusedException` with the reason `ActiveLimit` when the user
already has that many active tokens in the channel. A revoked, expired or replaced token does not count. Two concurrent
requests can both pass the check.

### Regeneration

`PersonalAccessTokenFacade::regenerate($personalAccessToken, $graceDays, $by, $maxActive)` replaces a token with a new one
of the same user, name, channel, IP addresses, tools and length of validity in whole months; a token that never expires is
replaced by one that never expires. The old token is marked as replaced (`replacedAt`) and works for the grace days, at most
until its own end. With 0 days it is revoked at once by the user `$by`.

It throws `PersonalAccessTokenRefusedException` with the reason `Revoked` or `Replaced` for a token that was revoked or
already replaced, also by a concurrent request, and stores no new token then. `$maxActive` is checked only for an expired
token, because the replacement of an active one adds none (`ActiveLimit`).

The new token is validated like in `create()`, so a token with a tool that is no longer registered fails with a
`ValidationException` and stays as it was. Change its tools with `updateTools()` first.

## OAuth for MCP clients

Opt-in OAuth 2.1 authorization server for the MCP endpoint of the application (`mcp_oauth`). An MCP client that
publishes a client ID metadata document (CIMD) connects without a token: it finds the server through
`/.well-known/oauth-protected-resource` (RFC 9728) and `/.well-known/oauth-authorization-server` (RFC 8414), sends the
user to `/oauth/authorize`, and the user gives the consent on a page of the host admin. The client gets an access token
`anzu_mat_…` and a refresh token `anzu_mrt_…` with the tools of the consent. There is no client secret. A client without
CIMD connects through the optional registration of configured clients with a fixed `client_id` (`registration` below)
or stays on personal access tokens.

Requirements:

* the `personal_access_token` section (the consent uses its tool resolver, constraint and tool scope);
* the common-bundle `mcp` section: `McpHostChecker` and its allowed hosts decide which host serves the routes;
* `symfony/twig-bundle` (error pages), `symfony/http-client` (client metadata documents) and `symfony/rate-limiter`
  (`rate_limiter`);
* Redis ≥ 6.2 and phpredis ≥ 6 (`GETDEL`, `SET … KEEPTTL`).

### Entity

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
the migration with `doctrine:migrations:diff`. The `user` foreign key has no `ON DELETE` rule (see *Deleting a user*).
The nullable `redirectUriLoopback` column tells whether the redirect URI of the connection is a loopback address, so
the client runs on the computer of the user; connections created before it was added have null.

### Configuration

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

### Rate limit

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

### Security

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

### Routes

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

### Leaked tokens

Anyone who finds a token can report it, and the bundle revokes its connection. A report revokes only a current token:
a personal access token, or the refresh token or latest access token of a connection, in either format, that is not
revoked, not expired and verifies with its secret. The latest access token still counts after it expired, while its
connection is active. With `token_format: old`, every access token of the old format counts until it expires, also one
issued before the last refresh; with `token_format: new` none does.
A previous refresh token, an unknown or foreign token and a token of a revoked connection change nothing, and the
answer is the same, so a report tells nothing about a token. A revoked connection is recorded as `leakRevoked` (see *Logs and monitoring*) and, with `api_alert` enabled, goes with the leak to the alert engine.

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

### Consent page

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

### Error pages

The HTML error pages of `/oauth/authorize` and `/oauth/authorize/complete` come from
`@AnzuSystemsAuth/McpOAuth/error.html.twig` in English. Override it in
`templates/bundles/AnzuSystemsAuthBundle/McpOAuth/error.html.twig` to translate it. The template gets one variable,
`pageError`, a value of `McpOAuthPageError` (`unsupportedClient`, `requestExpired`, `browserMismatch`, `unavailable`,
`tooManyRequests`).

### Deleting a user

Call `McpOAuthGrantFacade::deleteByUser($user)` next to `PersonalAccessTokenFacade::deleteByUser($user)`, in the same
transaction as the delete of the user: the `user` foreign key has no `ON DELETE` rule.

### Logs and monitoring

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

### Proxy and firewall rules

The paths `/.well-known/oauth-*`, `/oauth/token`, `/oauth/register` and the MCP endpoint without an `Authorization`
header or with `Bearer anzu_mat_…`, in both formats (`anzu_mat_{selector}_{secret}` and `anzu_mat_` with 64 hex
characters), must reach the application, and so must `/api/mcp/leaked-tokens` and
`/api/mcp/leaked-tokens/github`. A leaked token travels only in the request body, never in an `Authorization` header.
`/oauth/authorize*` is opened in the browser of the user. The cookie prefix `__Host-` needs a secure context, so a local host must be `https` or `*.localhost`.

### Permissions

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
`auth_mcp_manageConnections` a connection or personal access token of another user answers 404. Only the owner changes the tools of a connection: a connection of another user answers 404 also with
`auth_mcp_manageConnections`. A host may use `auth_mcp_connect` as its rule for who may use MCP at all, but on an MCP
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

### Notifications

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

## API alerts

Opt-in alert engine over the hourly API usage summary of common-bundle (`api_alert`). Rules of the host application
read the recent activity of every MCP connection, and the engine turns their findings into alerts, notifies the owner
and can revoke the connection.

Requirements:

* the `personal_access_token` section;
* the API log of common-bundle (`anzu_systems_common.api_log.enabled: true`), the source of the summary;
* the hourly API usage summary of common-bundle (`anzu_systems_common.api_log.usage_hourly_entity_class`) and its
  command `anzu:api-usage:process` in the cron of the host. `ApiAlertDetectionFacade` is the
  `ApiUsageAnomalyDetectorInterface` of common-bundle, so the engine runs after every recompute of the last hours.

### Configuration

```yaml
anzu_systems_auth:
  api_alert:
    enabled: true
    entity_class: App\Entity\ApiAlert
    rule_setting_entity_class: App\Entity\ApiAlertRuleSetting
    # Owners with one of these roles are never disconnected automatically.
    protected_roles: [ROLE_SUPER_ADMIN]
    history_days: 30          # at least 7
    learning_days: 7          # lower than history_days
    # Keeps the history before the detection window for one hour, shared by the runs of the command. It stores PHP objects,
    # so it must be empty after every release, e.g. a pool with a prefix per release.
    history_cache_pool: cache.api_alert_history
```

When common-bundle sets `api_log.usage_hourly_retention_days`, it must be longer than `history_days`.

### Entities

```php
use AnzuSystems\AuthBundle\Domain\ApiAlert\Repository\ApiAlertRepository;
use AnzuSystems\AuthBundle\Entity\AbstractApiAlert;
use Doctrine\ORM\Mapping as ORM;

#[ORM\Entity(repositoryClass: ApiAlertRepository::class)]
#[ORM\Table(name: 'api_alert')]
#[ORM\Index(name: 'IDX_credentialType_credentialId_rule_status', fields: ['credentialType', 'credentialId', 'rule', 'status'])]
#[ORM\Index(name: 'IDX_status_lastSeenAt', fields: ['status', 'lastSeenAt'])]
#[ORM\Index(name: 'IDX_channel_lastSeenAt', fields: ['channel', 'lastSeenAt'])]
class ApiAlert extends AbstractApiAlert
{
}
```

```php
use AnzuSystems\AuthBundle\Domain\ApiAlert\Repository\ApiAlertRuleSettingRepository;
use AnzuSystems\AuthBundle\Entity\AbstractApiAlertRuleSetting;
use Doctrine\ORM\Mapping as ORM;

#[ORM\Entity(repositoryClass: ApiAlertRuleSettingRepository::class)]
#[ORM\Table(name: 'api_alert_rule_setting')]
#[ORM\UniqueConstraint(name: 'UNIQ_channel_rule', fields: ['channel', 'rule'])]
class ApiAlertRuleSetting extends AbstractApiAlertRuleSetting
{
}
```

Generate the migration with the Doctrine diff command.

### Rules

A rule is a service of the host application with the attribute `#[AsApiAlertRule(channel: ApiLogChannel::Mcp)]`. The
attribute is repeatable: a rule with several attributes belongs to each of their channels and has a separate setting
in each. The rule implements one of two interfaces; the interface and the attribute are autoconfigured:

* `ApiAlertWindowRuleInterface`: `evaluate(ApiAlertConnectionActivity $activity, ApiAlertDetectionContext $context,
  ApiAlertRuleConfig $config)` yields the `ApiAlertFinding`s of one connection for the recomputed hours.
* `ApiAlertRevocationRuleInterface`: `getOperation()` names the revocation the rule reports
  (`ApiLogConnectionOperation`, such as `reuseRevoked` or `leakRevoked`). When a connection is revoked with that
  operation, the engine creates the alert of each such rule of the channel of the connection, once per connection.

Both define a code (`getCode()`, at most 32 characters, unique in a channel) and an `ApiAlertRuleDefinition`
(`getDefinition()`): the base severity, the switches `ownerNotify` and `autoDisconnect`, the parameters and, for a
window rule, the tools whose calls it reads in the history hours (`historyOperations`). A switch
(`ApiAlertRuleSwitch`) is `On` or `Off`, which an admin cannot change, `Optional`, which is off until an admin turns it
on, or `OptionalOn`, which is on until an admin turns it off. `ApiAlertRuleDto` tells the default of `ownerNotify` in
`ownerNotifyDefault`. `ApiAlertRuleConfig` holds the values in force: the stored setting of the rule, or the defaults.

The parameters of a rule are the cases of a string-backed enum of the host that implements `ApiAlertParamInterface`.
The value of a case is the name of the parameter: the admin API shows it, and the rule setting and the evidence of an
alert store it, so renaming a case needs a migration of the stored settings. `getDefinition()` of a case returns an
`ApiAlertParamDefinition`: the default, min, max, unit and an optional parameter of the same rule the value must be
greater than (`greaterThan`). The rule reads a value with `$config->getParam(CallVolumeParam::MinCalls)`.

```php
enum CallVolumeParam: string implements ApiAlertParamInterface
{
    case MinCalls = 'minCalls';
    case HighFromCalls = 'highFromCalls';

    public function getDefinition(): ApiAlertParamDefinition
    {
        return match ($this) {
            self::MinCalls => new ApiAlertParamDefinition(default: 500, min: 1, max: 10_000, unit: ApiAlertParamUnit::Count),
            self::HighFromCalls => new ApiAlertParamDefinition(default: 2_000, min: 2, max: 50_000, unit: ApiAlertParamUnit::Count, greaterThan: self::MinCalls),
        };
    }
}

enum CallVolumeMetric: string
{
    case CallsPerHour = 'callsPerHour';
}

#[AsApiAlertRule(channel: ApiLogChannel::Mcp)]
final class CallVolumeRule implements ApiAlertWindowRuleInterface
{
    public static function getCode(): string
    {
        return 'callVolume';
    }

    public function getDefinition(): ApiAlertRuleDefinition
    {
        return new ApiAlertRuleDefinition(
            baseSeverity: ApiAlertSeverity::Medium,
            ownerNotify: ApiAlertRuleSwitch::Optional,
            autoDisconnect: ApiAlertRuleSwitch::Optional,
            params: CallVolumeParam::cases(),
        );
    }

    public function evaluate(ApiAlertConnectionActivity $activity, ApiAlertDetectionContext $context, ApiAlertRuleConfig $config): iterable
    {
        $minCalls = $config->getParam(CallVolumeParam::MinCalls);
        $highFromCalls = $config->getParam(CallVolumeParam::HighFromCalls);
        foreach ($activity->windowHours as $hour) {
            if ($hour->calls < $minCalls) {
                continue;
            }

            yield ApiAlertFinding::createForHour(
                hour: $hour,
                comparisons: [ApiAlertComparison::createThreshold(metric: CallVolumeMetric::CallsPerHour, observed: $hour->calls, threshold: $minCalls)],
                raisedSeverity: $hour->calls >= $highFromCalls ? ApiAlertSeverity::High : null,
            );
        }
    }
}

#[AsApiAlertRule(channel: ApiLogChannel::Mcp)]
final class LeakedTokenRule implements ApiAlertRevocationRuleInterface
{
    public static function getCode(): string
    {
        return 'leakedToken';
    }

    public function getDefinition(): ApiAlertRuleDefinition
    {
        return new ApiAlertRuleDefinition(
            baseSeverity: ApiAlertSeverity::High,
            ownerNotify: ApiAlertRuleSwitch::On,
            autoDisconnect: ApiAlertRuleSwitch::On,
        );
    }

    public function getOperation(): ApiLogConnectionOperation
    {
        return ApiLogConnectionOperation::LeakRevoked;
    }
}
```

The container build fails when `api_alert` is enabled without the hourly usage summary, or when a rule implements none
or both rule types, has no `AsApiAlertRule` attribute, repeats the code of another rule in the same channel or has a
code longer than 32 characters.

The rule input and output (definition, context, finding, comparison, configuration) are in
`Domain\ApiAlert\Model\Rule`, the bodies and results of the admin API in `Domain\ApiAlert\Model\DataObject`, and the enums
in `Domain\ApiAlert\Model\Enum`. The interfaces of rules and parameters are in `AnzuSystems\AuthBundle\Contracts`, the
attribute is `AnzuSystems\AuthBundle\Attributes\AsApiAlertRule`.

### Findings and comparisons

The engine calls `evaluate()` of a window rule once per connection and skips a connection the rule is muted for. The
rule returns at most one finding per window hour, created with `ApiAlertFinding::createForHour(ApiAlertWindowHour $hour,
list<ApiAlertComparison> $comparisons, ?ApiAlertSeverity $raisedSeverity = null)`. The alert gets the base severity of
the rule definition; a rule passes `$raisedSeverity` only when the finding is more serious. The finding of a revocation
rule comes from the engine (`ApiAlertFinding::createForRevocation($metric)`): no window hour and one comparison whose
metric is the code of the rule and which observed 1 against a threshold of 1.

An `ApiAlertComparison` holds what the rule measured. Its metric is a case of a string-backed enum of the host, and the
evidence stores the value of the case:

* `ApiAlertComparison::createThreshold(BackedEnum $metric, int|float|list<string|null> $observed, int|float $threshold,
  int|float|null $baseline = null)`: an observed value, or a list of values, against a threshold, with the usual value
  of the connection when the threshold comes from it.
* `ApiAlertComparison::createNewValues(BackedEnum $metric, list<int|string|null> $new, list<int|string|null> $known)`:
  values the connection had not used before (`observed`) and the values it used (`baseline`), without a threshold.
  Numbers such as networks become texts, so a list in a comparison holds only texts and null.
* `ApiAlertComparison::createObserved(BackedEnum $metric, list<int|string|null> $observed)`: values of the hour without
  a baseline or a threshold, such as the IPs of the authentications refused for a wrong secret
  (`ApiAlertWindowHour::$invalidSecretIps`). As in every list, a value the owner has not confirmed clears their
  confirmation (see *Lifecycle*).

Every list of a comparison, also the one of `createThreshold()`, keeps its first
`ApiAlertEvidence::COMPARISON_VALUES_LIMIT` (10) values. The field `observedCut` of the comparison says that the finding
had more observed values than the list keeps.

### Context and evidence

`ApiAlertDetectionContext` covers one batch of `ApiAlertDetectionFacade::BATCH_SIZE` (200) connections of a channel.
Its `connections` hold an `ApiAlertConnectionActivity` per connection that is neither revoked nor expired: whether the
owner is protected, connection type (`local` for a personal access token or a loopback redirect URI, `hosted` for
another one, null when unknown), whether it is still learning (see below), its window hours, its history hours
(`ApiUsageConnectionHour` of common-bundle) and the countries, networks and user agent families it used before the
window. The history is the summary of the last `history_days` before the window. A connection is learning when its first
history hour is less than `learning_days` before the window, or when its history has no hour or neither a country nor a
user agent family; so a connection that comes back after a break longer than `history_days` learns again for
`learning_days`. Other connections of the same client count only through
`countClientConnectionsByAsn()`. A window hour (`ApiAlertWindowHour`) also has `errors`, the number of its failed calls.
The history is cached per connection in `history_cache_pool`; after each batch the
engine renews the lock of the usage processing of common-bundle (`ApiUsageProcessLock::renew()`) and stops the whole
detection, the remaining channels too, when another process took it over.

`ApiAlertConnectionActivity` also does the computations rules share:

* `findLastDayHours(DateTimeImmutable $until)`: the history and window hours from 23 hours before `$until` up to
  `$until`, the oldest first, as `ApiUsageConnectionHour`.
* `findNewCountries(ApiAlertWindowHour $hour)`, `findNewAsns($hour)` and `findNewUserAgentFamilies($hour)`: the values
  of a window hour the connection did not use before the window.
* `resolveBaseline(list<int> $historyValues, int $min, int $multiplier)`: an `ApiAlertBaseline` with `p95` and
  `threshold`. While the connection is learning, `p95` is null and the threshold is `$min`. After that, `p95` is the
  95th percentile (nearest rank) of the history values above zero, null without such a value, and the threshold is the
  higher of `$min` and `$multiplier` times `p95`.

An alert stores the evidence of its last finding: the hour, the connection type, the comparisons, the rule parameters,
the history length in days at the time of the finding (`historyDays`, the value of `history_days`), up to 10 IPs,
countries and networks, 5 user agent families and 5 context ids of the hour, the codes of the other rules with a
finding in the same hour (`relatedRules`) and, for a leak, the leak. Two more fields keep the values of the lists in the
comparisons across the findings, as `ApiAlertListedValues` with `metric` and `values`: `pendingValues` the owner has not
confirmed yet, and `confirmedValues`. Both are empty lists when there is nothing to keep, and each holds at most
`ApiAlertEvidence::LISTED_VALUES_LIMIT` (50) values per metric. The newest pending values go first; the confirmation puts
the values of the last finding first, then the other pending ones and the ones confirmed before. `pendingValuesCut` says
that `pendingValues` are not complete: a finding the owner has not confirmed yet had a cut list, or the oldest pending
values did not fit the limit; the confirmation clears it.

### Lifecycle

* A connection has at most one open alert per rule. A finding of a newer hour raises its occurrences; a finding of the
  same hour rewrites it only with a higher severity, with a listed value (such as a country) that the comparisons of the
  stored evidence do not have, or with the first cut list. The severity never goes down.
* The confirmation of the owner holds only for the values they confirmed. The listed values of a new alert (such as
  countries, networks or user agent families) are pending. A later finding replaces the comparisons, but adds its values
  to the pending ones, without those already confirmed, so a value stays pending until the owner confirms it, also when
  the later findings do not have it. The confirmation moves every pending value to the confirmed ones.
* When a finding rewrites the evidence of a confirmed alert and lists a value that is not confirmed, the engine clears the
  confirmation and the notification of the owner: the alert is `open` again and, when the rule has `ownerNotify`, the
  owner is warned again. Without `ownerNotify` the owner no longer sees the alert. A value confirmed in an earlier hour
  does not clear the confirmation when it comes back. A comparison of numbers has no such values and keeps the
  confirmation. A list of a comparison keeps only its first 10 values, and a cut value may be a new one, so a finding with
  a cut list (`observedCut`) clears the confirmation whenever it rewrites the evidence: in a newer hour, with a higher
  severity, and also in the same hour when the list was not cut before or has a value the last finding did not have, even a
  confirmed one. A list of exactly 10 confirmed values keeps the confirmation.
* A revoked or expired connection is skipped. A rule resolved as `ok` for a connection is muted for it for
  `AbstractApiAlert::MUTE_DAYS` (30) days.
* With `autoDisconnect` the engine revokes the connection (`autoRevoked`) and resolves the alert as
  `autoDisconnected` in one transaction, unless the owner has one of `protected_roles` or confirmed the alert. A finding
  that clears the confirmation disconnects the connection again. The connection stays when someone changed the
  alert after the engine read it, for example resolved it as `ok`: the run then logs an error and stops, and the next one
  decides again. A failed disconnect leaves the alert open, logs a warning and calls `notifyAutoDisconnectFailed()`; when a
  failed database write caused it, the run also stops and the next one processes the remaining connections.
* A revocation of a connection resolves its open alerts: as `disconnected` by the user who revoked it, as
  `autoDisconnected` after another kind of revocation. A revocation rule creates its alert once per connection,
  already resolved as `autoDisconnected`.
* An admin resolves an alert as `ok` or `disconnected`; `disconnected` stores the resolution and revokes the connection
  in one transaction, so a failed revocation leaves the alert open. The owner confirms an alert they were notified
  about.

The read-only field `state` (`ApiAlertState`) sums this up for the admin: `ok`, `disconnected` or `autoDisconnected`
for a resolved alert (its resolution), `ownerConfirmed` for an open alert the owner confirmed, and `open` for another
open alert. It is derived from `resolution` and `ownerConfirmedAt`, not stored.

### Notifier

`ApiAlertNotifierInterface` (`NoopApiAlertNotifier` by default, alias your own implementation) is called after the
alert or the rule setting is stored:

| Method | When |
|---|---|
| `notifyEscalated($alert)` | an alert becomes `high` and the same finding does not start an automatic disconnect |
| `notifyAutoDisconnected($alert)` | the engine revoked the connection of an alert |
| `notifyAutoDisconnectFailed($alert)` | the automatic disconnect failed: the alert is open, the connection still works and an admin has to disconnect it |
| `notifyConnectionRevoked($alert)` | the owner is to be told that the connection was revoked: an automatic disconnect, or an alert of a revocation rule with `ownerNotify` |
| `notifyOwnerWarning($alert)` | the owner is to be told about an open alert of a window rule with `ownerNotify`, once per alert and again after the engine cleared their confirmation |
| `notifyRuleChanged($setting, $changes, $changedBy)` | an admin changed the setting of a rule |

`$changes` is a list of `ApiAlertRuleChange` with `name` (a parameter, `ownerNotify` or `autoDisconnect`), `old` and
`new` (`int` for a parameter, `bool` for a switch), only for the values that changed.

Each method is called at most once per change, and the engine does not repeat a lost call. Only
`notifyAutoDisconnectFailed()` is called again in every run in which the automatic disconnect fails again, so it must be
idempotent per alert. The
implementation must not throw: the engine logs an exception as a failed finding or revocation rule, and
`ApiAlertRuleFacade::update()` passes it to its caller after the setting is stored.

`ApiAlertNotificationFacade` logs a warning before every `notifyEscalated()`, `API alert escalated.`
(`ApiAlertNotificationFacade::LOG_MESSAGE_ESCALATED`), before every `notifyAutoDisconnected()`,
`API alert disconnected its connection automatically.` (`ApiAlertNotificationFacade::LOG_MESSAGE_AUTO_DISCONNECTED`), and
before every `notifyAutoDisconnectFailed()`, `API alert automatic disconnect failed.`
(`ApiAlertNotificationFacade::LOG_MESSAGE_AUTO_DISCONNECT_FAILED`). All carry `alertId`, `rule`, `severity`,
`credentialType` and `credentialId`; the failed disconnect also `exception`, and the escalated alert of a revocation rule
after a leak `origin`, `tokenKind`, `source` and `url` of the leak. A host can send the logs of
`ApiAlertNotificationFacade` to its own channel.

### Admin API of the host

The bundle ships no controllers for alerts. The host application calls these services from its own admin controllers;
they check no permissions, and the acting user is an argument. `findAllVisibleToOwner()` and `confirmByOwner()` return
whole alerts, with the `note` of the admin and their id in `resolvedBy` and `modifiedBy`: an endpoint for the owner
leaves out `note`, `resolvedBy`, `createdBy` and `modifiedBy`.

| Service | Method | Errors |
|---|---|---|
| `ApiAlertRepository` | `findByFilter($filter)` with an `ApiAlertFilterDto`: a page of alerts with `totalCount` | |
| `ApiAlertRepository` | `findAllVisibleToOwner($owner, $filter)` with an `ApiAlertMyFilterDto`: up to 20 alerts the owner was notified about and that were last seen in the last 30 days, the latest seen first | |
| `ApiAlertRepository` | `countOpenBySeverity($channel)` | |
| `ApiAlertFacade` | `resolve($alert, $dto, $by)` | 422 `error_field_invalid` (`resolution`), `error_field_length_max` (`note`), `api_alert_not_open` (`status`), `entity_changed_meantime` (`lockingVersion`); 503 when the connection cannot be revoked |
| `ApiAlertFacade` | `confirmByOwner($alert, $dto, $user)` | 404 when the user is not the notified owner; 422 `api_alert_not_open` (`status`), `entity_changed_meantime` (`lockingVersion`) |
| `ApiAlertRuleFacade` | `listRules($channel)`: rules with their settings and `counts` of the last `counts.days` (30) days | |
| `ApiAlertRuleFacade` | `update($channel, $code, $dto, $by)` | 404 for an unknown rule; 422 `api_alert_rule_not_editable` (`rule`), `error_field_invalid`, `error_field_range_min`, `error_field_range_max` (`params.<name>`, `ownerNotify`, `autoDisconnect`), `entity_changed_meantime` (`lockingVersion`) |

The filters of both lists are request DTOs in `Domain\ApiAlert\Model\Filter`, and each property is a query parameter.
The host fills them with `#[SerializeParam]`; `findByFilter()` validates the filter. A list parameter takes
comma-separated values, an unknown parameter is ignored, and an invalid value answers 422.

| Parameter | `ApiAlertFilterDto` | `ApiAlertMyFilterDto` |
|---|---|---|
| `states` | `ApiAlertState` values, none for every state; the open alerts are `states=open,ownerConfirmed` | the same |
| `severities` | `ApiAlertSeverity` values | |
| `rule`, `credentialName` | text | |
| `channel` | `ApiLogChannel` | |
| `credentialType` | `McpAuthMethod` | |
| `userId` | id of the owner | |
| `lastSeenAtFrom`, `lastSeenAtTo` | date and time, both included | |
| `limit` | 1 to 100, default 20 | |
| `offset` | 0 or more, default 0 | |
| `order` | `order[<field>]=asc` or `desc` in any case, a field of `ApiAlertOrder`: `lastSeenAt`, `severity` (`desc` puts `high` first) or `id`; default `order[lastSeenAt]=desc` | |

The list of the owner keeps its own order and limit.

### Deleting a user

The alerts of a user block the delete of the user, and so do the alerts the user resolved, created or last changed
(`resolvedBy`, `createdBy`, `modifiedBy`) and the rule settings the user created or last changed: these foreign keys have
no `ON DELETE` rule.
