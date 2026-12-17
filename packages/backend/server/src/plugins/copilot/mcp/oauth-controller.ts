import {
  Body,
  Controller,
  Get,
  HttpCode,
  HttpStatus,
  Param,
  Post,
  Query,
  Req,
  Res,
} from '@nestjs/common';
import type { Request, Response } from 'express';

import { ActionForbidden, getRequestCookie, Throttle } from '../../../base';
import { AuthService, CurrentUser, Public } from '../../../core/auth';
import { CopilotEnabled } from '../feature';
import { type AuthorizeRequest, McpOAuthError, McpOAuthService } from './oauth';

const asString = (value: unknown) => (typeof value === 'string' ? value : '');

const toAuthorizeRequest = (
  input: Record<string, unknown>
): AuthorizeRequest => ({
  clientId: asString(input.client_id),
  redirectUri: asString(input.redirect_uri),
  codeChallenge: asString(input.code_challenge),
  codeChallengeMethod: asString(input.code_challenge_method),
  resource: asString(input.resource),
  state: asString(input.state) || undefined,
});

@CopilotEnabled()
@Controller()
export class McpOAuthController {
  constructor(private readonly oauth: McpOAuthService) {}

  @Public()
  @Get('/.well-known/oauth-protected-resource/api/workspaces/:workspaceId/mcp')
  protectedResource(@Param('workspaceId') workspaceId: string) {
    return this.oauth.protectedResourceMetadata(workspaceId);
  }

  @Public()
  @Get('/.well-known/oauth-authorization-server')
  authorizationServer() {
    return this.oauth.authorizationServerMetadata();
  }

  @Public()
  @Throttle('default', { limit: 20, ttl: 60_000 })
  @Post('/api/mcp/oauth/register')
  async register(@Body() body: unknown, @Res() res: Response) {
    const input = (body ?? {}) as Record<string, unknown>;
    await this.reply(res, HttpStatus.CREATED, async () =>
      this.oauth.register(input.client_name, input.redirect_uris)
    );
  }

  @Public()
  @Throttle('default', { limit: 30, ttl: 60_000 })
  @Post('/api/mcp/oauth/token')
  async token(@Body() body: unknown, @Res() res: Response) {
    res.setHeader('Cache-Control', 'no-store');
    await this.reply(res, HttpStatus.OK, () =>
      this.oauth.exchange((body ?? {}) as Record<string, unknown>)
    );
  }

  @Get('/api/mcp/oauth/consent')
  async consent(
    @CurrentUser() user: CurrentUser,
    @Query() query: Record<string, unknown>,
    @Res() res: Response
  ) {
    await this.reply(res, HttpStatus.OK, () =>
      this.oauth.describe(user.id, toAuthorizeRequest(query))
    );
  }

  @Post('/api/mcp/oauth/authorize')
  @HttpCode(HttpStatus.OK)
  async authorize(
    @CurrentUser() user: CurrentUser,
    @Req() req: Request,
    @Body() body: unknown,
    @Res() res: Response
  ) {
    // the user approves from our own page: refuse forged cross-site posts
    const cookie = getRequestCookie(req, AuthService.csrfCookieName);
    if (!cookie || req.get('x-affine-csrf-token') !== cookie) {
      throw new ActionForbidden();
    }
    const input = (body ?? {}) as Record<string, unknown>;
    await this.reply(res, HttpStatus.OK, () =>
      this.oauth.authorize(user.id, toAuthorizeRequest(input), {
        allow: input.allow === true,
        readWrite: input.read_write === true,
      })
    );
  }

  private async reply(
    res: Response,
    status: HttpStatus,
    run: () => Promise<object>
  ) {
    try {
      res.status(status).json(await run());
    } catch (error) {
      if (!(error instanceof McpOAuthError)) throw error;
      res
        .status(HttpStatus.BAD_REQUEST)
        .json({ error: error.error, error_description: error.description });
    }
  }
}
