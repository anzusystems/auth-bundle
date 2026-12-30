API alerts
==========

Opt-in alert engine over the hourly API usage summary of common-bundle (`api_alert`). Rules of the host application
read the recent activity of every connection of their channel, and the engine turns their findings into alerts, notifies the owner
and can revoke the connection.

Requirements:

* the `personal_access_token` section ([Personal access tokens](personal_access_tokens.md));
* the API log of common-bundle (`anzu_systems_common.api_log.enabled: true`), the source of the summary;
* the hourly API usage summary of common-bundle (`anzu_systems_common.api_log.usage_hourly_entity_class`) and its
  command `anzu:api-usage:process` in the cron of the host. `ApiAlertDetectionFacade` is the
  `ApiUsageAnomalyDetectorInterface` of common-bundle, so the engine runs after every recompute of the last hours.

## Configuration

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

## Entities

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

## Rules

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

## Findings and comparisons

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
  confirmation (see [Lifecycle](#lifecycle)).

Every list of a comparison, also the one of `createThreshold()`, keeps its first
`ApiAlertEvidence::COMPARISON_VALUES_LIMIT` (10) values. The field `observedCut` of the comparison says that the finding
had more observed values than the list keeps.

## Context and evidence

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
  95th percentile (nearest rank) of the history values above zero, null without such a value (an idle hour does not count,
  most hours of a person have no call and the baseline would be zero), and the threshold is the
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

## Lifecycle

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

## Notifier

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

## Admin API of the host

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

## Deleting a user

The alerts of a user block the delete of the user, and so do the alerts the user resolved, created or last changed
(`resolvedBy`, `createdBy`, `modifiedBy`) and the rule settings the user created or last changed: these foreign keys have
no `ON DELETE` rule.
