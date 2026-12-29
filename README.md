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

## Documentation

* [Personal access tokens](src/Resources/doc/personal_access_tokens.md): the entity, the tool lists, the commands, channels and IP
  addresses, regeneration
* [OAuth for MCP clients](src/Resources/doc/mcp_oauth.md): the authorization server, the consent, leaked tokens, logs, permissions
* [API alerts](src/Resources/doc/api_alerts.md): the alert engine, its rules, the lifecycle of an alert, the notifier
