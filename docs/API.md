# Suggested REST API

All endpoints require authentication except registration/login. Admin endpoints require role-based authorization and audit logging.

## Identity and referrals
- `POST /v1/auth/register`
- `POST /v1/auth/verify-contact`
- `POST /v1/auth/login`
- `GET /v1/me`
- `GET /v1/me/referral`
- `GET /v1/me/team?level=1..10`

## Products and sales
- `GET /v1/catalog`
- `POST /v1/catalog` (approved sellers only)
- `POST /v1/orders`
- `POST /v1/orders/{id}/payment-intent`
- `POST /v1/webhooks/payment` (signed provider webhook only)

## Live
- `POST /v1/live/sessions`
- `POST /v1/live/sessions/{id}/join`
- `POST /v1/live/sessions/{id}/gifts`
- `POST /v1/live/sessions/{id}/end`

## Wallet and withdrawals
- `GET /v1/wallet`
- `GET /v1/wallet/ledger`
- `POST /v1/withdrawals`
- `GET /v1/withdrawals`

## Admin
- `GET /v1/admin/sales`
- `POST /v1/admin/sales/{id}/approve`
- `POST /v1/admin/commission-plans`
- `POST /v1/admin/countries/{code}/enable`
- `POST /v1/admin/withdrawals/{id}/review`
- `GET /v1/admin/audit-log`

## Required controls
- Idempotency keys for payment webhooks and commission generation.
- Never accept client-calculated commission amounts.
- Verify completed payment server-side before issuing commissions.
- Use ledger entries; never overwrite balances directly.
- Record reversals for refunds/chargebacks.
- Rate-limit authentication, referrals, gifts, and withdrawal endpoints.
