import { cssVar } from '@toeverything/theme';
import { cssVarV2 } from '@toeverything/theme/v2';
import { style } from '@vanilla-extract/css';

export const card = style({
  width: 400,
  maxWidth: 'calc(100vw - 32px)',
  display: 'flex',
  flexDirection: 'column',
  gap: 16,
  zIndex: 1,
});
export const title = style({
  fontSize: 20,
  fontWeight: 600,
  color: cssVarV2('text/primary'),
});
export const text = style({
  fontSize: cssVar('fontSm'),
  lineHeight: '22px',
  color: cssVarV2('text/secondary'),
  wordBreak: 'break-all',
});
export const option = style({
  display: 'flex',
  alignItems: 'center',
  gap: 8,
  fontSize: cssVar('fontSm'),
  color: cssVarV2('text/primary'),
});
export const actions = style({
  display: 'flex',
  justifyContent: 'flex-end',
  gap: 8,
});
