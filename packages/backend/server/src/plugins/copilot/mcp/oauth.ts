import { createHash } from 'node:crypto';

import { Injectable } from '@nestjs/common';
import { McpAccessMode } from '@prisma/client';

import { Cache, CryptoHelper, URLHelper } from '../../../base';
import { DocReader } from '../../../core/doc';
import { PermissionAccess } from '../../../core/permission';
import { Models } from '../../../models';
import { McpCredentialService } from './credential';

const CODE_TTL_MS = 5 * 60 * 1000;
const TOKEN_DAYS = 90;
const MAX_REDIRECT_URIS = 10;
const MAX_REDIRECT_URI_LENGTH = 2048;
const LOOPBACK_HOSTS = new Set(['localhost', '127.0.0.1', '[::1]']);
const FORBIDDEN_SCHEMES = new Set([
  'javascript:',
  'data:',
  'file:',
  'vbscript:',
  'blob:',
  'about:',
]);
const RESOURCE_PATH = /^\/api\/workspaces\/([\w-]{1,64})\/mcp\/?$/;

/**
 * Error in the shape of RFC 6749 section 5.2.
 */
export class McpOAuthError extends Error {
  constructor(
    readonly error:
      | 'invalid_request'
      | 'invalid_client'
      | 'invalid_grant'
      | 'invalid_target'
      | 'invalid_redirect_uri'
      | 'unsupported_grant_type',
    // fixed text, safe to return to the client
    readonly description: string
  ) {
    super(description);
  }
}

export type AuthorizeRequest = {
  clientId: string;
  redirectUri: string;
  codeChallenge: string;
  codeChallengeMethod: string;
  resource: string;
  state?: string;
};

type AuthorizationCode = {
  userId: string;
  workspaceId: string;
  accessMode: McpAccessMode;
  clientId: string;
  clientName: string;
  redirectUri: string;
  codeChallenge: string;
};

/**
 * OAuth 2.1 authorization server for the workspace MCP endpoint, as required by
 * the MCP authorization spec. The issued access token is a regular MCP
 * credential, so users can revoke it from the workspace settings.
 */
@Injectable()
export class McpOAuthService {
  constructor(
    private readonly cache: Cache,
    private readonly crypto: CryptoHelper,
    private readonly url: URLHelper,
    private readonly ac: PermissionAccess,
    private readonly models: Models,
    private readonly docReader: DocReader,
    private readonly credentials: McpCredentialService
  ) {}

  get issuer() {
    return this.url.requestBaseUrl.replace(/\/$/, '');
  }

  get readWriteAvailable() {
    return env.dev || env.namespaces.canary;
  }

  resourceMetadataUrl(workspaceId: string) {
    return `${this.issuer}/.well-known/oauth-protected-resource/api/workspaces/${encodeURIComponent(workspaceId)}/mcp`;
  }

  protectedResourceMetadata(workspaceId: string) {
    return {
      resource: `${this.issuer}/api/workspaces/${encodeURIComponent(workspaceId)}/mcp`,
      authorization_servers: [this.issuer],
      bearer_methods_supported: ['header'],
      resource_name: 'AFFiNE workspace MCP',
    };
  }

  authorizationServerMetadata() {
    return {
      issuer: this.issuer,
      authorization_endpoint: `${this.issuer}/oauth/authorize`,
      token_endpoint: `${this.issuer}/api/mcp/oauth/token`,
      registration_endpoint: `${this.issuer}/api/mcp/oauth/register`,
      response_types_supported: ['code'],
      grant_types_supported: ['authorization_code'],
      code_challenge_methods_supported: ['S256'],
      token_endpoint_auth_methods_supported: ['none'],
    };
  }

  /**
   * Dynamic client registration (RFC 7591). Clients are public and nothing is
   * stored: the client id is the registration itself, encrypted by the server.
   */
  register(clientName: unknown, redirectUris: unknown) {
    if (
      !Array.isArray(redirectUris) ||
      !redirectUris.length ||
      redirectUris.length > MAX_REDIRECT_URIS ||
      !redirectUris.every(uri => this.isAllowedRedirectUri(uri))
    ) {
      throw new McpOAuthError('invalid_redirect_uri', 'Invalid redirect_uris');
    }
    const name =
      (typeof clientName === 'string' && clientName.trim().slice(0, 64)) ||
      'MCP client';
    const clientId = Buffer.from(
      this.crypto.encrypt(
        JSON.stringify({ t: 'mcp-client', n: name, r: redirectUris })
      ),
      'base64'
    ).toString('base64url');

    return {
      client_id: clientId,
      client_name: name,
      redirect_uris: redirectUris as string[],
      grant_types: ['authorization_code'],
      response_types: ['code'],
      token_endpoint_auth_method: 'none',
    };
  }

  async describe(userId: string, request: AuthorizeRequest) {
    const { client, workspaceId } = await this.validate(userId, request);
    // the name column is filled lazily, so read it through the workspace doc
    const workspace = await this.models.workspace.get(workspaceId);
    const name =
      workspace?.name ??
      (await this.docReader.getWorkspaceContent(workspaceId))?.name;
    return {
      clientName: client.name,
      redirectUri: request.redirectUri,
      workspaceName: name || workspaceId,
      readWriteAvailable: this.readWriteAvailable,
    };
  }

  async authorize(
    userId: string,
    request: AuthorizeRequest,
    decision: { allow: boolean; readWrite: boolean }
  ) {
    const { client, workspaceId } = await this.validate(userId, request);
    const redirect = new URL(request.redirectUri);
    if (request.state) redirect.searchParams.set('state', request.state);
    redirect.searchParams.set('iss', this.issuer);

    if (!decision.allow) {
      redirect.searchParams.set('error', 'access_denied');
      return { redirectUrl: redirect.toString() };
    }

    const code = this.crypto.randomBytes(32).toString('base64url');
    const stored = await this.cache.set<AuthorizationCode>(
      this.codeKey(code),
      {
        userId,
        workspaceId,
        accessMode:
          decision.readWrite && this.readWriteAvailable
            ? McpAccessMode.READ_WRITE
            : McpAccessMode.READ_ONLY,
        clientId: request.clientId,
        clientName: client.name,
        redirectUri: request.redirectUri,
        codeChallenge: request.codeChallenge,
      },
      { ttl: CODE_TTL_MS }
    );
    if (!stored) throw new Error('Failed to store MCP authorization code');

    redirect.searchParams.set('code', code);
    return { redirectUrl: redirect.toString() };
  }

  async exchange(body: Record<string, unknown>) {
    if (body.grant_type !== 'authorization_code') {
      throw new McpOAuthError(
        'unsupported_grant_type',
        'Only authorization_code is supported'
      );
    }
    const { code, client_id, redirect_uri, code_verifier } = body;
    if (
      typeof code !== 'string' ||
      typeof client_id !== 'string' ||
      typeof redirect_uri !== 'string' ||
      typeof code_verifier !== 'string'
    ) {
      throw new McpOAuthError('invalid_request', 'Missing parameters');
    }

    // single use: the code is consumed even if the checks below fail
    const grant = await this.cache.getAndDelete<AuthorizationCode>(
      this.codeKey(code)
    );
    const challenge = createHash('sha256')
      .update(code_verifier)
      .digest('base64url');
    if (
      !grant ||
      grant.clientId !== client_id ||
      grant.redirectUri !== redirect_uri ||
      !this.crypto.compare(challenge, grant.codeChallenge)
    ) {
      throw new McpOAuthError('invalid_grant', 'Invalid authorization code');
    }

    // access may have been removed since the user approved
    await this.ac
      .user(grant.userId)
      .workspace(grant.workspaceId)
      .assert('Workspace.Read');

    const { token } = await this.credentials.create({
      userId: grant.userId,
      workspaceId: grant.workspaceId,
      name: grant.clientName,
      accessMode: grant.accessMode,
      expirationDays: TOKEN_DAYS,
    });
    return {
      access_token: token,
      token_type: 'Bearer',
      expires_in: TOKEN_DAYS * 24 * 60 * 60,
    };
  }

  private async validate(userId: string, request: AuthorizeRequest) {
    const client = this.parseClient(request.clientId);
    if (
      !client.redirectUris.some(registered =>
        this.matchRedirectUri(registered, request.redirectUri)
      )
    ) {
      throw new McpOAuthError('invalid_redirect_uri', 'Unknown redirect_uri');
    }
    if (
      request.codeChallengeMethod !== 'S256' ||
      !/^[\w-]{43,128}$/.test(request.codeChallenge)
    ) {
      throw new McpOAuthError('invalid_request', 'PKCE with S256 is required');
    }
    const workspaceId = request.resource.startsWith(this.issuer)
      ? RESOURCE_PATH.exec(request.resource.slice(this.issuer.length))?.[1]
      : undefined;
    if (!workspaceId) {
      throw new McpOAuthError('invalid_target', 'Unknown resource');
    }
    await this.ac.user(userId).workspace(workspaceId).assert('Workspace.Read');
    return { client, workspaceId };
  }

  private parseClient(clientId: string) {
    try {
      const client = JSON.parse(this.crypto.decrypt(clientId)) as {
        t: string;
        n: string;
        r: string[];
      };
      if (client.t === 'mcp-client') {
        return { name: client.n, redirectUris: client.r };
      }
    } catch {
      // not issued by this server
    }
    throw new McpOAuthError('invalid_client', 'Unknown client_id');
  }

  private isAllowedRedirectUri(uri: unknown) {
    if (typeof uri !== 'string' || uri.length > MAX_REDIRECT_URI_LENGTH) {
      return false;
    }
    const parsed = URL.parse(uri);
    if (!parsed || parsed.hash || FORBIDDEN_SCHEMES.has(parsed.protocol)) {
      return false;
    }
    return parsed.protocol !== 'http:' || LOOPBACK_HOSTS.has(parsed.hostname);
  }

  // native clients listen on a random loopback port (RFC 8252 section 7.3)
  private matchRedirectUri(registered: string, requested: string) {
    if (registered === requested) return true;
    const a = URL.parse(registered);
    const b = URL.parse(requested);
    if (!a || !b || !LOOPBACK_HOSTS.has(a.hostname) || b.hash) return false;
    a.port = '';
    b.port = '';
    return a.toString() === b.toString();
  }

  private codeKey(code: string) {
    return `mcp:oauth:code:${this.crypto.sha256(code).toString('hex')}`;
  }
}
