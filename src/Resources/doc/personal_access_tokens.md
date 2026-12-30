Personal access tokens
======================

Opt-in personal access token (PAT) authentication: a bearer token bound to a user and stored as an HMAC with a server
key, with optional expiration, revocation and expiry notifications. A token has the format
`anzu_pat_{selector}_{secret}`, a selector of 16 and a secret of 64 lower-case hex characters. A token of the old format
(`anzu_pat_` and a SHA-256 hash in the database) is still accepted until a later release removes it. Disabled by default — a project that does not enable it needs no schema or
configuration changes after a bundle upgrade.

Tokens are issued and changed with the `anzu:personal-access-token:*` commands, or by the host through
`PersonalAccessTokenFacade`; with `mcp_oauth` enabled, `PersonalAccessTokenController` ([Routes](mcp_oauth.md#routes)) lists and revokes
the ones of the `mcp` channel as well. They are meant for systems and
clients without OAuth; people connect MCP clients through the `mcp_oauth` section ([OAuth for MCP clients](mcp_oauth.md)).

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
requests and cached client metadata documents. The hash of a token of the new format is an HMAC-SHA256 of its kind,
selector, user id and secret, so a copy of the database does not verify it without the key. The key is checked when a
token is first created or verified, not when the container is built, so an env placeholder works. Change it only when it
leaks: a new value invalidates every token of the new format, every MCP connection (each client connects again with a
consent) and every authorization flow in progress. List the personal access tokens to issue again with
`SELECT id, user_id, channel, name, allowed_ips, expires_at, read_tools, explicit_read_tools, write_tools FROM personal_access_token WHERE selector IS NOT NULL AND revoked_at IS NULL AND replaced_at IS NULL AND (expires_at IS NULL OR expires_at > UTC_TIMESTAMP());`.
Revoke each token of the `mcp` channel without `allowed_ips` with `anzu:personal-access-token:revoke` and create it
again with the same tools: without `--read-tool` or `--no-read-tools` the new token gets every read tool its user may use.
The command creates only `mcp` tokens without `allowedIps`, so do not revoke a token of another channel or with
`allowed_ips`: replace it with `PersonalAccessTokenFacade::regenerate()` and 0 grace days, which refuses a token that is
already revoked.

`token_format: old` issues tokens as 7.x did (SHA-256, MCP access tokens in Redis, personal access tokens without a
selector) and reads both formats. `new` issues the new format, keeps the MCP access token on its connection in the
database and refuses an MCP access token of the old format with 401; the client refreshes it. A refresh token of the old
format (64 hex characters after its prefix) and a personal access token of the old format (any text after `anzu_pat_` that
is not the new format) are accepted with both values and checked by SHA-256. Deploy with `old`, switch
to `new` when every process of the host runs this version, and do not go back to an earlier version after the switch:
it refuses every token of the new format. Going back to `old` keeps every token working, but MCP access tokens are
read from Redis again, so a write to Redis gives access to any connection.

The migration adds the nullable `selector` with a unique index to the personal access token table, and `selector`,
`access_token_hash` and `access_token_expires_at` to the MCP connection table. Give every existing connection a random
selector of 16 lower-case hex characters, in MySQL `LOWER(HEX(RANDOM_BYTES(8)))`. The personal access token table also has
`channel` (not null, `mcp` by default), `allowed_ips` (nullable JSON) and `replaced_at` (nullable), see [Channels and IP
addresses](#channels-and-ip-addresses) and [Regeneration](#regeneration).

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

## Channels and IP addresses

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
the parent call, otherwise the client can forge its address. The addresses of the proxy must then be in the configured trusted
proxies: without the header `getClientIp()` returns the address of an unlisted proxy instead of the client. List only the
addresses of the proxy, not `REMOTE_ADDR` or a range that such a client can call from: the client would then be a trusted
proxy itself and could forge its address in `X-Forwarded-For`.

A token of another channel is refused with the reason `channelMismatch` and another address with `ipNotAllowed`, both
only after the secret is verified. The answer is the same 401 as for every other refused token.

With `maxActive`, `create()` throws `PersonalAccessTokenRefusedException` with the reason `ActiveLimit` when the user
already has that many active tokens in the channel. A revoked, expired or replaced token does not count. Two concurrent
requests can both pass the check.

## Regeneration

`PersonalAccessTokenFacade::regenerate($personalAccessToken, $graceDays, $by, $maxActive)` replaces a token with a new one
of the same user, name, channel, IP addresses, tools and length of validity in whole months; a token that never expires is
replaced by one that never expires. The old token is marked as replaced (`replacedAt`) and works for the grace days, at most
until its own end. With 0 days it is revoked at once by the user `$by`.

It throws `PersonalAccessTokenRefusedException` with the reason `Revoked` or `Replaced` for a token that was revoked or
already replaced, also by a concurrent request, and stores no new token then. `$maxActive` is checked only for an expired
token, because the replacement of an active one adds none (`ActiveLimit`).

The new token is validated like in `create()`, so a token with a tool that is no longer registered fails with a
`ValidationException` and stays as it was. Change its tools with `updateTools()` first. That method refuses an expired token,
so create a new token instead of such an expired one.
