import { Button } from '@affine/component';
import { AffineOtherPageLayout } from '@affine/component/affine-other-page-layout';
import { SignInPageContainer } from '@affine/component/auth-components';
import { SignInBackgroundArts } from '@affine/core/components/sign-in/background-arts';
import { UserFriendlyError } from '@affine/error';
import { useI18n } from '@affine/i18n';
import { useService } from '@toeverything/infra';
import { useEffect, useState } from 'react';
import { useLocation, useNavigate } from 'react-router-dom';

import { FetchService } from '../../../modules/cloud';
import * as styles from './mcp-authorize.css';

interface Consent {
  clientName: string;
  redirectUri: string;
  workspaceName: string;
  readWriteAvailable: boolean;
}

const csrfHeader = (): Record<string, string> => {
  const prefix = 'affine_csrf_token=';
  const cookie = document.cookie
    .split('; ')
    .find(value => value.startsWith(prefix));
  return cookie ? { 'x-affine-csrf-token': cookie.slice(prefix.length) } : {};
};

export const Component = () => {
  const t = useI18n();
  const fetchService = useService(FetchService);
  const navigate = useNavigate();
  const { search } = useLocation();
  const [consent, setConsent] = useState<Consent | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [readWrite, setReadWrite] = useState(false);
  const [submitting, setSubmitting] = useState(false);

  useEffect(() => {
    const abort = new AbortController();
    fetchService
      .fetch(`/api/mcp/oauth/consent${search}`, { signal: abort.signal })
      .then(res => res.json())
      .then(setConsent)
      .catch(e => {
        if (abort.signal.aborted) return;
        const err = UserFriendlyError.fromAny(e);
        if (err.status === 401) {
          const back = encodeURIComponent(`/oauth/authorize${search}`);
          Promise.resolve(
            navigate(`/sign-in?redirect_uri=${back}`, { replace: true })
          ).catch(console.error);
          return;
        }
        setError(err.message);
      });
    return () => abort.abort();
  }, [fetchService, navigate, search]);

  const decide = (allow: boolean) => {
    setSubmitting(true);
    fetchService
      .fetch('/api/mcp/oauth/authorize', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', ...csrfHeader() },
        body: JSON.stringify({
          ...Object.fromEntries(new URLSearchParams(search)),
          allow,
          read_write: readWrite,
        }),
      })
      .then(res => res.json())
      .then(({ redirectUrl }) => location.assign(redirectUrl))
      .catch(e => {
        setError(UserFriendlyError.fromAny(e).message);
        setSubmitting(false);
      });
  };

  return (
    <AffineOtherPageLayout>
      <SignInBackgroundArts />
      <SignInPageContainer>
        <div className={styles.card}>
          <div className={styles.title}>
            {t['com.affine.mcp-oauth.title']()}
          </div>
          {error ? <div className={styles.text}>{error}</div> : null}
          {consent && !error ? (
            <>
              <div className={styles.text}>
                {t['com.affine.mcp-oauth.description']({
                  client: consent.clientName,
                  workspace: consent.workspaceName,
                })}
              </div>
              <div className={styles.text}>
                {t['com.affine.mcp-oauth.redirect']({
                  url: consent.redirectUri,
                })}
              </div>
              {consent.readWriteAvailable ? (
                <label className={styles.option}>
                  <input
                    type="checkbox"
                    checked={readWrite}
                    onChange={e => setReadWrite(e.target.checked)}
                  />
                  {t['com.affine.mcp-oauth.read-write']()}
                </label>
              ) : null}
              <div className={styles.actions}>
                <Button disabled={submitting} onClick={() => decide(false)}>
                  {t['com.affine.mcp-oauth.deny']()}
                </Button>
                <Button
                  variant="primary"
                  disabled={submitting}
                  onClick={() => decide(true)}
                >
                  {t['com.affine.mcp-oauth.allow']()}
                </Button>
              </div>
            </>
          ) : null}
        </div>
      </SignInPageContainer>
    </AffineOtherPageLayout>
  );
};
