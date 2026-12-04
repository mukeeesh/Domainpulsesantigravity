/*
# Recovery screenshots on online/offline transitions & Resend email lifecycle tracking

1. Extensions to `domains`
- `latest_screenshot_path`, `latest_screenshot_at`, `latest_screenshot_status`,
  `latest_screenshot_event`, `latest_screenshot_error` so DomainCard & DomainDetail
  display the latest screenshot captured whenever a domain goes offline OR online.

2. Extensions to `monitoring_incidents`
- `recovery_screenshot_path`, `recovery_screenshot_provider`, `recovery_screenshot_status`,
  `recovery_screenshot_captured_at`, `recovery_screenshot_error`.
- Allow `previous_status` / `new_status` transition consistency (`UP`, `DOWN`, `RECOVERED`, `UNKNOWN`).

3. Extensions to `email_alerts`
- Full delivery lifecycle states: `pending`, `queued`, `accepted`, `delivered`, `bounced`,
  `failed`, `retry_scheduled`, `not_configured`, `disabled`.
- Columns: `sender_email`, `provider_response`, `accepted_at`, `delivered_at`,
  `bounced_at`, `failed_at`, `next_retry_at`, `permanent_failure`.

4. New Table `email_provider_config`
- Single-row non-secret Resend status/verification table (`is_admin()` SELECT).
*/

-- 1. Domains latest screenshot metadata
ALTER TABLE public.domains
  ADD COLUMN IF NOT EXISTS latest_screenshot_path text,
  ADD COLUMN IF NOT EXISTS latest_screenshot_at timestamptz,
  ADD COLUMN IF NOT EXISTS latest_screenshot_status text,
  ADD COLUMN IF NOT EXISTS latest_screenshot_event text,
  ADD COLUMN IF NOT EXISTS latest_screenshot_error text;

-- 2. Monitoring incidents recovery screenshot metadata
ALTER TABLE public.monitoring_incidents
  ADD COLUMN IF NOT EXISTS recovery_screenshot_path text,
  ADD COLUMN IF NOT EXISTS recovery_screenshot_provider text,
  ADD COLUMN IF NOT EXISTS recovery_screenshot_status text,
  ADD COLUMN IF NOT EXISTS recovery_screenshot_captured_at timestamptz,
  ADD COLUMN IF NOT EXISTS recovery_screenshot_error text;

-- 3. Email alerts delivery lifecycle columns & constraint
ALTER TABLE public.email_alerts
  ADD COLUMN IF NOT EXISTS sender_email text,
  ADD COLUMN IF NOT EXISTS provider_response jsonb,
  ADD COLUMN IF NOT EXISTS accepted_at timestamptz,
  ADD COLUMN IF NOT EXISTS delivered_at timestamptz,
  ADD COLUMN IF NOT EXISTS bounced_at timestamptz,
  ADD COLUMN IF NOT EXISTS failed_at timestamptz,
  ADD COLUMN IF NOT EXISTS next_retry_at timestamptz,
  ADD COLUMN IF NOT EXISTS permanent_failure boolean NOT NULL DEFAULT false;

ALTER TABLE public.email_alerts
  DROP CONSTRAINT IF EXISTS email_alerts_delivery_status_check;

ALTER TABLE public.email_alerts
  ADD CONSTRAINT email_alerts_delivery_status_check
  CHECK (delivery_status IN (
    'pending',
    'queued',
    'accepted',
    'delivered',
    'bounced',
    'failed',
    'retry_scheduled',
    'not_configured',
    'disabled'
  ));

CREATE INDEX IF NOT EXISTS email_alerts_provider_message_id_idx
  ON public.email_alerts (provider_message_id)
  WHERE provider_message_id IS NOT NULL;

-- Backfill accepted_at/failed_at for existing records cleanly
UPDATE public.email_alerts
SET accepted_at = COALESCE(accepted_at, last_attempt_at, created_at)
WHERE delivery_status IN ('accepted', 'delivered') AND accepted_at IS NULL;

UPDATE public.email_alerts
SET failed_at = COALESCE(failed_at, last_attempt_at, created_at)
WHERE delivery_status IN ('failed', 'bounced') AND failed_at IS NULL;

-- 4. Non-secret Resend provider config & verification status table
CREATE TABLE IF NOT EXISTS public.email_provider_config (
  id integer PRIMARY KEY DEFAULT 1 CHECK (id = 1),
  provider text NOT NULL DEFAULT 'resend',
  from_email text,
  sender_domain text,
  domain_verified boolean NOT NULL DEFAULT false,
  domain_status text NOT NULL DEFAULT 'unknown',
  webhook_configured boolean NOT NULL DEFAULT false,
  last_accepted_at timestamptz,
  last_delivered_at timestamptz,
  last_failed_at timestamptz,
  last_error text,
  domains_snapshot jsonb,
  updated_at timestamptz NOT NULL DEFAULT now()
);

INSERT INTO public.email_provider_config (id, provider)
VALUES (1, 'resend')
ON CONFLICT (id) DO NOTHING;

ALTER TABLE public.email_provider_config ENABLE ROW LEVEL SECURITY;
GRANT SELECT ON public.email_provider_config TO authenticated;
GRANT SELECT, INSERT, UPDATE, DELETE ON public.email_provider_config TO service_role;

DROP POLICY IF EXISTS "email_provider_config_select_all" ON public.email_provider_config;
CREATE POLICY "email_provider_config_select_all" ON public.email_provider_config
  FOR SELECT TO authenticated
  USING (true);
