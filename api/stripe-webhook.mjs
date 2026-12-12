// Приём уведомлений об оплате от Stripe и запись статуса в Google-таблицу.
// Переменные окружения в Vercel (Settings → Environment Variables):
//   STRIPE_WEBHOOK_SECRET  — секрет подписи вебхука из Stripe (whsec_...)
//   APPS_SCRIPT_URL        — ссылка /exec скрипта таблицы
//   APPS_SCRIPT_TOKEN      — любой длинный пароль, тот же, что в свойствах скрипта (WEBHOOK_TOKEN)
//   STRIPE_PAYMENT_LINK_ID — необязательно: ID ссылки оплаты мини-курса (plink_...).
//                            Если задан, в таблицу идут только оплаты по этой ссылке.
//
// Stripe шлёт сюда ВСЕ оплаты аккаунта. В таблицу попадают только оплаты мини-курса:
// те, что пришли с лендинга (у них есть ID заявки вида L..., client_reference_id),
// или, если задан STRIPE_PAYMENT_LINK_ID, оплаты по этой ссылке. Остальные пропускаются.
import crypto from 'node:crypto';

const TOLERANCE_SEC = 300;

function verifyStripeSignature(rawBody, header, secret) {
  if (!header || !secret) return false;
  const parts = header.split(',').map(p => p.split('='));
  const t = parts.find(([k]) => k === 't')?.[1];
  const sigs = parts.filter(([k]) => k === 'v1').map(([, v]) => v);
  if (!t || !sigs.length) return false;
  if (Math.abs(Date.now() / 1000 - Number(t)) > TOLERANCE_SEC) return false;
  const expected = crypto.createHmac('sha256', secret).update(`${t}.${rawBody}`, 'utf8').digest('hex');
  const exp = Buffer.from(expected, 'hex');
  return sigs.some(s => {
    const b = Buffer.from(s, 'hex');
    return b.length === exp.length && crypto.timingSafeEqual(b, exp);
  });
}

const STATUS_BY_EVENT = {
  'checkout.session.completed': s => (s.payment_status === 'paid' ? 'Оплачено' : 'Ожидает подтверждения банка'),
  'checkout.session.async_payment_succeeded': () => 'Оплачено',
  'checkout.session.async_payment_failed': () => 'Оплата не прошла',
};

const LEAD_ID_RE = /^L[0-9a-z]{9,16}$/;

function isMiniCoursePayment(s) {
  const linkId = process.env.STRIPE_PAYMENT_LINK_ID;
  if (linkId) return s.payment_link === linkId;
  return LEAD_ID_RE.test(s.client_reference_id || '');
}

export async function POST(request) {
  const rawBody = await request.text();
  if (!verifyStripeSignature(rawBody, request.headers.get('stripe-signature'), process.env.STRIPE_WEBHOOK_SECRET)) {
    return new Response('invalid signature', { status: 400 });
  }

  const event = JSON.parse(rawBody);
  const toStatus = STATUS_BY_EVENT[event.type];
  if (!toStatus) return new Response('ignored', { status: 200 });

  const s = event.data.object;
  if (!isMiniCoursePayment(s)) return new Response('ignored: not mini-course', { status: 200 });
  const c = s.customer_details || {};
  const params = new URLSearchParams({
    type: 'payment',
    token: process.env.APPS_SCRIPT_TOKEN || '',
    lead_id: s.client_reference_id || '',
    payment_status: toStatus(s),
    name: c.name || '',
    email: c.email || '',
    phone: c.phone || '',
    amount: s.amount_total != null ? (s.amount_total / 100).toFixed(2) + ' ' + String(s.currency || '').toUpperCase() : '',
    session_id: s.id || '',
  });

  const res = await fetch(process.env.APPS_SCRIPT_URL, { method: 'POST', body: params });
  const text = await res.text();
  if (!res.ok || !text.startsWith('ok')) {
    // Stripe повторит отправку позже
    return new Response('sheet update failed', { status: 500 });
  }
  return new Response('ok', { status: 200 });
}
