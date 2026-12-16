<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Domain\McpOAuth\Facade;

use AnzuSystems\AuthBundle\Domain\McpOAuth\Checker\McpOAuthRedirectUriChecker;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Exception\McpOAuthException;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Exception\McpOAuthPageException;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Exception\McpOAuthRedirectException;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Exception\McpOAuthRequestDecidedException;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Factory\McpOAuthRedirectUrlFactory;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Factory\McpOAuthSecretFactory;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Model\Enum\McpHmacPurpose;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Model\Enum\McpOAuthDecision;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Model\Enum\McpOAuthPageError;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Model\McpOAuthAuthorizationRequestDto;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Model\McpOAuthAuthorizationServerMetadataDto;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Model\McpOAuthAuthorizeResultDto;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Model\McpOAuthCodeDto;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Model\McpOAuthConsentDto;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Model\McpOAuthConsentResultDto;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Model\McpOAuthParameters;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Provider\McpOAuthServerMetadataProvider;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Resolver\McpOAuthClientResolver;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Store\McpOAuthAuthorizationRequestStore;
use AnzuSystems\AuthBundle\Domain\McpOAuth\Store\McpOAuthCodeStore;
use AnzuSystems\AuthBundle\Domain\PersonalAccessToken\Resolver\PersonalAccessTokenToolResolver;
use AnzuSystems\AuthBundle\Domain\PersonalAccessToken\Validator\PersonalAccessTokenGrantableToolsValidator;
use AnzuSystems\AuthBundle\Util\McpTokenUtil;
use AnzuSystems\CommonBundle\Exception\ValidationException;
use AnzuSystems\CommonBundle\Helper\StringHelper;
use AnzuSystems\CommonBundle\Validator\Validator;
use AnzuSystems\Contracts\AnzuApp;
use AnzuSystems\Contracts\Entity\AnzuUser;
use AnzuSystems\SerializerBundle\Exception\SerializerException;
use Psr\Cache\InvalidArgumentException;
use Random\RandomException;
use RedisException;
use Symfony\Component\HttpKernel\Exception\NotFoundHttpException;
use UnexpectedValueException;

final readonly class McpOAuthAuthorizationFacade
{
    public const int MAX_STATE_LENGTH = 2_048;

    private const string CODE_CHALLENGE_PATTERN = '~^[A-Za-z0-9_-]{43}$~';
    private const string BROWSER_BINDING_PATTERN = '~^' . McpOAuthSecretFactory::SECRET_REQUIREMENT . '$~';

    public function __construct(
        private McpOAuthClientResolver $clientResolver,
        private McpOAuthRedirectUriChecker $redirectUriChecker,
        private McpOAuthServerMetadataProvider $metadataProvider,
        private McpOAuthRedirectUrlFactory $redirectUrlFactory,
        private McpOAuthSecretFactory $secretFactory,
        private McpOAuthAuthorizationRequestStore $requestStore,
        private McpOAuthCodeStore $codeStore,
        private PersonalAccessTokenToolResolver $toolResolver,
        private PersonalAccessTokenGrantableToolsValidator $grantableToolsValidator,
        private Validator $validator,
        private McpTokenUtil $tokenUtil,
    ) {
    }

    /**
     * @throws McpOAuthPageException
     * @throws McpOAuthRedirectException
     * @throws RandomException
     * @throws SerializerException
     * @throws InvalidArgumentException
     */
    public function authorize(McpOAuthParameters $parameters, ?string $browserBinding): McpOAuthAuthorizeResultDto
    {
        if ($parameters->isDuplicated(McpOAuthParameters::CLIENT_ID) || $parameters->isDuplicated(McpOAuthParameters::REDIRECT_URI)) {
            throw new McpOAuthPageException(McpOAuthPageError::UnsupportedClient);
        }
        $clientId = (string) $parameters->findOne(McpOAuthParameters::CLIENT_ID);
        $client = $this->clientResolver->resolveByClientId($clientId);
        $redirectUri = $parameters->findOne(McpOAuthParameters::REDIRECT_URI);
        if (null === $redirectUri || false === $this->redirectUriChecker->isRegistered($client, $redirectUri)) {
            throw new McpOAuthPageException(McpOAuthPageError::UnsupportedClient);
        }

        $state = $parameters->findOne(McpOAuthParameters::STATE);
        $error = $this->findAuthorizationError($parameters);
        if (is_string($error)) {
            throw new McpOAuthRedirectException(error: $error, redirectUri: $redirectUri, state: $state);
        }

        if (false === is_string($browserBinding) || 1 !== preg_match(self::BROWSER_BINDING_PATTERN, $browserBinding)) {
            $browserBinding = $this->secretFactory->createBrowserBinding();
        }
        $requestId = $this->secretFactory->createRequestId();

        try {
            $this->requestStore->create(new McpOAuthAuthorizationRequestDto(
                requestId: $requestId,
                clientId: $clientId,
                clientName: $this->clientResolver->resolveClientName($client),
                redirectUri: $redirectUri,
                codeChallenge: (string) $parameters->findOne(McpOAuthParameters::CODE_CHALLENGE),
                resource: $this->metadataProvider->provideResource(),
                browserBindingHash: $this->tokenUtil->createHmac(McpHmacPurpose::BrowserBinding, $browserBinding),
                expiresAt: AnzuApp::date()->modify(sprintf('+%d seconds', McpOAuthAuthorizationRequestStore::LIFETIME_SECONDS)),
                state: $state,
            ));
        } catch (RedisException $exception) {
            throw new McpOAuthRedirectException(
                error: McpOAuthException::ERROR_TEMPORARILY_UNAVAILABLE,
                redirectUri: $redirectUri,
                state: $state,
                previous: $exception,
            );
        }

        return new McpOAuthAuthorizeResultDto(requestId: $requestId, browserBinding: $browserBinding);
    }

    /**
     * @throws ValidationException
     * @throws McpOAuthRequestDecidedException
     * @throws NotFoundHttpException
     * @throws RandomException
     * @throws RedisException
     * @throws SerializerException
     */
    public function approve(string $requestId, McpOAuthConsentDto $consent, AnzuUser $user): McpOAuthConsentResultDto
    {
        $this->validator->validate($consent);
        $this->grantableToolsValidator->validate(
            readTools: $consent->readTools,
            explicitReadTools: $consent->explicitReadTools,
            writeTools: $consent->writeTools,
            grantableToolNames: $this->toolResolver->resolveGrantableToolNames(),
        );
        $request = $this->claimPendingRequest($requestId);
        $request->decision = McpOAuthDecision::Approved;
        $request->userId = $user->getId();
        $request->tools = $consent;

        return $this->storeDecision($request);
    }

    /**
     * @throws McpOAuthRequestDecidedException
     * @throws NotFoundHttpException
     * @throws RandomException
     * @throws RedisException
     * @throws SerializerException
     */
    public function deny(string $requestId): McpOAuthConsentResultDto
    {
        $request = $this->claimPendingRequest($requestId);
        $request->decision = McpOAuthDecision::Denied;

        return $this->storeDecision($request);
    }

    /**
     * @throws McpOAuthPageException
     * @throws RandomException
     * @throws SerializerException
     */
    public function complete(string $requestId, ?string $browserBinding, ?string $approval): string
    {
        try {
            $request = $this->consumeVerifiedRequest(requestId: $requestId, browserBinding: $browserBinding, approval: $approval);
        } catch (RedisException $exception) {
            throw new McpOAuthPageException(McpOAuthPageError::Unavailable, $exception);
        }
        if ($request->decision->isNot(McpOAuthDecision::Approved)) {
            return $this->redirectUrlFactory->createErrorUrl(
                redirectUri: $request->redirectUri,
                error: McpOAuthException::ERROR_ACCESS_DENIED,
                state: $request->state,
            );
        }
        if (null === $request->userId) {
            throw new UnexpectedValueException(sprintf('The approved MCP OAuth request "%s" has no user.', $request->requestId));
        }

        $code = $this->secretFactory->createCode();
        try {
            $this->codeStore->create(
                plainCode: $code,
                code: new McpOAuthCodeDto(
                    clientId: $request->clientId,
                    clientName: $request->clientName,
                    redirectUri: $request->redirectUri,
                    codeChallenge: $request->codeChallenge,
                    resource: $request->resource,
                    userId: $request->userId,
                    tools: $request->tools,
                ),
            );
        } catch (RedisException $exception) {
            throw new McpOAuthPageException(McpOAuthPageError::Unavailable, $exception);
        }

        return $this->redirectUrlFactory->createCodeUrl(
            redirectUri: $request->redirectUri,
            code: $code,
            state: $request->state,
        );
    }

    /**
     * @throws McpOAuthPageException
     * @throws RedisException
     * @throws SerializerException
     */
    private function consumeVerifiedRequest(string $requestId, ?string $browserBinding, ?string $approval): McpOAuthAuthorizationRequestDto
    {
        $request = $this->requestStore->findOneByRequestId($requestId);
        if (null === $request) {
            throw new McpOAuthPageException(McpOAuthPageError::RequestExpired);
        }
        $approvalHash = $request->approvalHash;
        if (null === $approvalHash
            || false === $this->tokenUtil->isHmacMatching(expectedHash: $request->browserBindingHash, purpose: McpHmacPurpose::BrowserBinding, value: $browserBinding)
            || false === $this->tokenUtil->isHmacMatching(expectedHash: $approvalHash, purpose: McpHmacPurpose::Approval, value: $approval)
        ) {
            // A guess that brings a secret gets no second try; a prefetch or a tab without any secret leaves the
            // request to the browser that started it.
            if (StringHelper::isNotEmpty((string) $browserBinding) || StringHelper::isNotEmpty((string) $approval)) {
                $this->requestStore->deleteByRequestId($requestId);
            }

            throw new McpOAuthPageException(null === $approvalHash ? McpOAuthPageError::RequestExpired : McpOAuthPageError::BrowserMismatch);
        }

        return $this->requestStore->consumeOneByRequestId($requestId)
            ?? throw new McpOAuthPageException(McpOAuthPageError::RequestExpired);
    }

    private function findAuthorizationError(McpOAuthParameters $parameters): ?string
    {
        if ($parameters->hasDuplicates()) {
            return McpOAuthException::ERROR_INVALID_REQUEST;
        }
        $responseType = $parameters->findOne(McpOAuthParameters::RESPONSE_TYPE);
        if (null === $responseType) {
            return McpOAuthException::ERROR_INVALID_REQUEST;
        }
        if (StringHelper::isNotSame($responseType, McpOAuthAuthorizationServerMetadataDto::RESPONSE_TYPE_CODE)) {
            return McpOAuthException::ERROR_UNSUPPORTED_RESPONSE_TYPE;
        }
        if (1 !== preg_match(self::CODE_CHALLENGE_PATTERN, (string) $parameters->findOne(McpOAuthParameters::CODE_CHALLENGE))
            || StringHelper::isNotSame((string) $parameters->findOne(McpOAuthParameters::CODE_CHALLENGE_METHOD), McpOAuthAuthorizationServerMetadataDto::CODE_CHALLENGE_METHOD_S256)
            || ((string) $parameters->findOne(McpOAuthParameters::STATE) |> mb_strlen(...)) > self::MAX_STATE_LENGTH
        ) {
            return McpOAuthException::ERROR_INVALID_REQUEST;
        }
        $resource = $parameters->findOne(McpOAuthParameters::RESOURCE);
        if (is_string($resource) && false === $this->metadataProvider->isResource($resource)) {
            return McpOAuthException::ERROR_INVALID_TARGET;
        }

        return null;
    }

    /**
     * @throws McpOAuthRequestDecidedException
     * @throws NotFoundHttpException
     * @throws RedisException
     * @throws SerializerException
     */
    private function claimPendingRequest(string $requestId): McpOAuthAuthorizationRequestDto
    {
        $request = $this->requestStore->findOneByRequestId($requestId);
        if (null === $request) {
            throw new NotFoundHttpException();
        }
        if ($request->decision->isNot(McpOAuthDecision::Pending) || false === $this->requestStore->claimDecision($requestId)) {
            throw new McpOAuthRequestDecidedException();
        }

        return $request;
    }

    /**
     * @throws NotFoundHttpException
     * @throws RandomException
     * @throws RedisException
     * @throws SerializerException
     */
    private function storeDecision(McpOAuthAuthorizationRequestDto $request): McpOAuthConsentResultDto
    {
        $approval = $this->secretFactory->createApproval();
        $request->approvalHash = $this->tokenUtil->createHmac(McpHmacPurpose::Approval, $approval);
        if (false === $this->requestStore->updateDecision($request)) {
            throw new NotFoundHttpException();
        }

        return new McpOAuthConsentResultDto(
            $this->metadataProvider->provideAuthorizationCompleteUrl(requestId: $request->requestId, approval: $approval),
        );
    }
}
