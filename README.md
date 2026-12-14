# Taka Live Streaming Income — Global MLM Starter

This is a **starter blueprint/source scaffold**, not a production-ready app or APK.

## Product model
- Global member registration, subject to country eligibility and local legal review.
- Revenue sources: live-streaming services and genuine product/service sales.
- Ten-level referral attribution.
- Commissions are paid only from verified, completed, eligible sales/service revenue.
- No commissions for recruitment, joining fees, membership purchases, or deposits.
- Refunds/chargebacks reverse the related commission entries.
- Country-specific KYC, tax, payment, privacy, and consumer-protection rules must be configured before launch.

## Suggested architecture
- Android client: Kotlin/Jetpack Compose (or Flutter if cross-platform is preferred).
- Backend: Node.js + TypeScript REST API.
- Database: PostgreSQL.
- Authentication: verified email/phone, MFA for admins.
- Live streaming: integrate a licensed streaming provider; do not build media transport from scratch.
- Payments: approved local payment gateways per country; manual personal-wallet transfers are not a scalable global payment solution.
- Admin: role-based dashboard with audit logs and dual approval for sensitive money actions.

## Starter files
- `database/schema.sql`: initial PostgreSQL data model.
- `backend/commission-engine.js`: pure illustrative commission calculation with ten configurable rates.
- `docs/API.md`: suggested API surface.
- `docs/COMPLIANCE.md`: launch safeguards and go-live checklist.

## Important
The included commission percentages are **example defaults only**. They must be reviewed against actual margins and local law. This scaffold has no authentication, payment integration, streaming integration, production database connection, or deployable APK.
